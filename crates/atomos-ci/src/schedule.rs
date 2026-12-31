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
use jiff::Timestamp;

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
    /// The looks of the register of technology choices counted, in the
    /// commit of the checkout the job runs in: each row looked at too long
    /// ago said ([`atomos_conformance::technology_register::lapsed`]) --
    /// the lapse a date makes, which no gate refuses (C-TECHNOLOGY-2).
    Looks,
    /// The upstreams the checkout the job runs in follows, and the crates
    /// its locks pin, read for newer releases, each a dated work item
    /// (`atomos-watch`, a program of its own the job builds and starts
    /// with `cargo run`): the items said, and every source not read.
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
            // A stage's too: the run that installs what the stage builds
            // with and runs it under the pinned release, never the stage
            // alone, which would build with whatever rustup chooses.
            Work::Refresh(_)
            | Work::Looks
            | Work::Watch
            | Work::Judged
            | Work::Stage(_)
            | Work::Compared => {
                format!("cargo xtask schedule run {}", self.name)
            }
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
    does: "reads every upstream the code of the checkout it runs in follows or is generated from -- a crates.io release, a Git tag or a Git commit, as the manifests declare it -- and every crate `Cargo.lock` and `fuzz/Cargo.lock` pin, and keeps each newer release as a dated work item, due by the intake's rule and said once as it opens, is raised, falls unread past its read-by day (urgent, 2 days, `cargo xtask schedule read-item` marking it read), falls overdue, closes or is withdrawn (`ci/jobs/atomos-upstream-watch.{service,timer}`, its state in `~/.local/state/atomos-watch`); a source it could not read is said with the day it was last read, stale past two days, and fails the run",
    work: Work::Watch,
    schedule: Schedule::Every { hours: 24 },
    needs: "the network to crates.io and the upstreams' Git hosts; `curl` and Git; a checkout of `develop` at `~/atomos-develop/atomos`, which the unit brings to the newest `develop` of `~/atomos.bundle` before each run, as the technology choices' job does",
    place: Place::RouterVm,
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
    TECHNOLOGY_CHOICES,
    UPSTREAM_WATCH,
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
/// `configuration` it reads the pin's with) and the register of technology
/// choices' (`atomos_conformance::technology_register`, with the page's reader
/// and the day's, which the job `technology-choices` counts its looks by), the
/// one reader of a lock (`atomos-cargo`'s `lock`), which the snapshot reads an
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
/// schedule's own: a change to them renews no machine's program.
pub const CODE: [(&str, &[u8]); 21] = [
    (
        "crates/atomos-ci/src/schedule.rs",
        include_bytes!("schedule.rs"),
    ),
    (
        "crates/atomos-ci/src/tools/mod.rs",
        include_bytes!("tools/mod.rs"),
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
        "crates/atomos-ci/src/snapshot/toolchain.rs",
        include_bytes!("snapshot/toolchain.rs"),
    ),
    (
        "crates/atomos-ci/src/adopted.rs",
        include_bytes!("adopted.rs"),
    ),
    atomos_conformance::origin::SOURCES[0],
    atomos_conformance::origin::SOURCES[1],
    atomos_conformance::origin::SOURCES[2],
    atomos_cargo_workspace::origin::SOURCES[0],
    atomos_cargo_workspace::origin::SOURCES[1],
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
        "crates/atomos-cargo/src/lock.rs",
        atomos_cargo::lock::SOURCE,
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
    match arguments
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        [] | ["list"] => Ok(Command::List),
        ["run", name] => job(name).map(|job| Command::Run(job, Given::Recorded)),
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
            | Work::Looks
            | Work::Watch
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
        ["read-item", directory, upstream, release] => Ok(Command::ReadItem(
            [directory, upstream, release].map(|word| (*word).to_owned()),
        )),
        _ => Err(Misused::NoCommand(arguments.join(" "))),
    }
}

/// What `cargo xtask schedule help` says.
pub const USAGE: &str = "usage: cargo xtask schedule [list | run <job> | check <job> [<release>] | code | install | read-item <directory> <upstream> <release>]\n\n\
    \x20 list           the CI's scheduled jobs, each defined once (docs/ci.md, \"Scheduled jobs\")\n\
    \x20 run <job>      the job, here and now\n\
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
    \x20 read-item <directory> <upstream> <release>\n\
    \x20                the upstream watch's item of that crate's directory or lock, upstream\n\
    \x20                and release said read by you today, in the watch's state: an urgent\n\
    \x20                item is to be read within two days of the day it was found urgent;\n\
    \x20                exit 1 where the watch keeps no such item\n";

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
        Command::Code => {
            let paths: Vec<&str> = CODE.iter().map(|(path, _)| *path).collect();
            output.answer(&format!("{}\n", paths.join("\n")));
            Ok(())
        }
        Command::CodeOf(checkout) => built_from(&checkout, output),
        Command::Compared(release) => compared(&release, &places, output),
        Command::Install => install(&places, output),
        Command::ReadItem(item) => read_item(
            Program::cargo(),
            Path::new("."),
            places.home.as_deref(),
            &item,
        ),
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
fn run(job: &Job, given: &Given, places: &Places, output: &Output) -> Result<(), Failed> {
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
        Work::Looks => looks(Path::new("."), crate::rules::today(), output),
        Work::Watch => watched(Program::cargo(), Path::new("."), places.home.as_deref()),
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

/// This machine's jobs installed for the person: the running task program
/// and the toolchain snapshot's verifier copied to `~/.local/libexec/atomos`,
/// the schedule's code the program was built from recorded beside them
/// ([`record`]), each job's units written to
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
    for (from, to) in [
        (program, copy.clone()),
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
    record(&libexec)?;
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
    use std::path::Path;

    use atomos_output::Output;

    use super::{
        Command, JOBS, Job, Misused, Place, Schedule, Work, installed, named, of, read, service,
        table, timer,
    };
    use crate::process::Program;
    use crate::snapshot::adopted::Given;
    use crate::snapshot::{Kind, Places};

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
            Some("*-*-* 00/6:00:00")
        );
        // A day's: systemd 257 refuses an hour repeated every 24 hours.
        assert_eq!(
            Schedule::Every { hours: 24 }.calendar().as_deref(),
            Some("*-*-* 00:00:00")
        );
        assert_eq!(
            Schedule::Every { hours: 6 }.cron().as_deref(),
            Some("0 */6 * * *")
        );
        assert_eq!(Schedule::Continuous.calendar(), None);
        assert_eq!(Schedule::Continuous.cron(), None);
    }

    /// Verifies: REQ-CI-15. Technique: equivalence partitioning over
    /// the schedules of times -- every job's, and every number of hours
    /// that divides the day, the day itself among them. Oracle: systemd's
    /// own reading of a calendar (`systemd-analyze calendar`, systemd 257)
    /// -- it reads each, normalises it to itself, and its next two starts
    /// lie that many hours apart -- Debian's, pinned (decision 0077), as
    /// the machines that run the timers have it.
    #[test]
    #[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
    fn every_schedule_of_times_is_a_calendar_systemd_starts_every_so_many_hours() {
        let jobs = JOBS.iter().filter_map(|job| match job.schedule {
            Schedule::Every { hours } => Some(hours),
            Schedule::Continuous | Schedule::Daily { .. } | Schedule::Upon(_) => None,
        });
        let dividing = (1..=24).filter(|hours| 24 % hours == 0);
        for hours in jobs.chain(dividing) {
            let calendar = Schedule::Every { hours }
                .calendar()
                .expect("a schedule of times");
            let said = atomos_testkit::run::pinned("systemd-analyze")
                .args(["calendar", "--iterations=2", &calendar])
                .env("TZ", "UTC")
                .env("LC_ALL", "C")
                .output()
                .expect("systemd-analyze asked");
            let text = String::from_utf8_lossy(&said.stdout);
            assert!(
                said.status.success(),
                "{calendar}: {}",
                String::from_utf8_lossy(&said.stderr)
            );
            assert!(
                text.lines()
                    .any(|line| line.trim() == format!("Normalized form: {calendar}")),
                "{calendar}: {text}"
            );
            // "    Next elapse: Wed 2026-12-30 00:00:00 UTC", then
            // "   Iteration #2: Wed 2026-12-30 06:00:00 UTC".
            let starts: Vec<jiff::civil::DateTime> = text
                .lines()
                .filter_map(|line| {
                    let (label, when) = line.trim().split_once(": ")?;
                    ["Next elapse", "Iteration #2"]
                        .contains(&label)
                        .then_some(when)
                })
                .map(|when| {
                    let civil = when
                        .split_once(' ')
                        .and_then(|(_, rest)| rest.strip_suffix(" UTC"))
                        .unwrap_or_else(|| panic!("{calendar}: {when}"));
                    civil
                        .parse()
                        .unwrap_or_else(|_| panic!("{calendar}: {civil}"))
                })
                .collect();
            let [first, second] = starts[..] else {
                panic!("{calendar}: two starts: {text}");
            };
            assert_eq!(
                first.duration_until(second),
                jiff::SignedDuration::from_hours(i64::from(hours)),
                "{calendar}: {text}"
            );
        }
    }

    #[test]
    fn every_job_is_named_once_and_found_by_its_name() {
        for (index, job) in JOBS.iter().enumerate() {
            assert_eq!(named(job.name), Some(job));
            assert!(JOBS[..index].iter().all(|other| other.name != job.name));
        }
        assert_eq!(named("nothing"), None);
        assert_eq!(
            named("fuzzing").map(super::Job::command).as_deref(),
            Some("cargo xtask schedule run fuzzing")
        );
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
            timer.contains("\nOnCalendar=*-*-* 00/6:00:00\n")
                && timer.contains("\nPersistent=true\n")
                && !timer.contains('@'),
            "{timer}"
        );
        assert_eq!(super::timer(&JOBS[0]), None);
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
        assert!(table.contains("every 6 hours, and at once after a start that missed one (`OnCalendar=*-*-* 00/6:00:00`, cron `0 */6 * * *`)"));
    }

    /// Verifies: REQ-CI-16. Technique: equivalence partitioning over the
    /// jobs of no times -- the release lane's steps. Oracle: specification
    /// -- defined once with the rest and written in the table, installed by
    /// none of the CI's timers, run only by their own units.
    #[test]
    fn the_release_lane_s_steps_are_defined_once_and_run_by_their_own_units() {
        let lane: Vec<&Job> = JOBS
            .iter()
            .filter(|job| matches!(job.work, Work::Lane(_)))
            .collect();
        assert_eq!(
            lane.iter()
                .map(|job| job.name)
                .collect::<Vec<_>>()
                .join(" "),
            "after-landing after-landing-bisect release-build release-signature"
        );
        let table = table();
        for job in &lane {
            assert!(
                table.contains(&format!("| {} | `{}`: ", job.title, job.command())),
                "{table}"
            );
            assert_eq!(
                read(&["check".to_owned(), job.name.to_owned()]),
                Err(Misused::NoSnapshot(job.name.to_owned()))
            );
            let failed = super::run(
                job,
                &Given::Recorded,
                &Places::default(),
                &Output::kept(false).0,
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

    /// Verifies: REQ-CI-6, REQ-CI-16, REQ-CI-649, REQ-CI-650. Technique:
    /// syntax -- each command, the advisories' refresh and check given a
    /// checkout, the schedule's code listed and compared, a word taken for
    /// an option, a job of no snapshot checked, a job there is none of,
    /// words of no command. Oracle: specification -- the usage.
    #[test]
    fn the_command_line_is_read_as_its_usage_says() {
        let words = |line: &str| {
            line.split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        assert_eq!(read(&[]), Ok(Command::List));
        assert_eq!(read(&words("list")), Ok(Command::List));
        assert_eq!(read(&words("install")), Ok(Command::Install));
        assert_eq!(
            read(&words("read-item Cargo.lock syn 2.0.1")),
            Ok(Command::ReadItem(
                ["Cargo.lock", "syn", "2.0.1"].map(str::to_owned)
            ))
        );
        assert_eq!(
            read(&words("run fuzzing")),
            Ok(Command::Run(&super::FUZZING, Given::Recorded))
        );
        assert_eq!(
            read(&words("run advisory-snapshot .")),
            Ok(Command::Run(
                &super::ADVISORY_SNAPSHOT,
                Given::Checkout(".".into())
            ))
        );
        assert_eq!(
            read(&words("check advisory-snapshot ../tree")),
            Ok(Command::CheckAdopted("../tree".into()))
        );
        assert_eq!(read(&words("code")), Ok(Command::Code));
        assert_eq!(
            read(&words("code /srv/checkout")),
            Ok(Command::CodeOf("/srv/checkout".into()))
        );
        for line in [
            "run toolchain-snapshot .",
            "run advisory-snapshot --adopted",
            "run advisory-snapshot --adopted a.lock 1.101.0",
            "run fuzzing --adopted a.lock 1.1.1",
            "check advisory-snapshot --checkout",
            "code --all",
            "code a b",
        ] {
            assert_eq!(
                read(&words(line)),
                Err(Misused::NoCommand(line.to_owned())),
                "{line}"
            );
        }
        assert_eq!(
            read(&words("check toolchain-snapshot")),
            Ok(Command::Check(Kind::Toolchain))
        );
        // A release's installed toolchain held to its record: the
        // toolchain snapshot's alone, and a release by its whole version.
        assert_eq!(
            read(&words("check toolchain-snapshot 1.101.0")),
            Ok(Command::Compared("1.101.0".to_owned()))
        );
        for (line, word) in [
            ("check toolchain-snapshot stable", "stable"),
            ("check toolchain-snapshot .", "."),
        ] {
            assert_eq!(
                read(&words(line)),
                Err(Misused::NoRelease(word.to_owned())),
                "{line}"
            );
        }
        assert_eq!(
            read(&words("check technology-choices 1.101.0")),
            Err(Misused::NoCommand(
                "check technology-choices 1.101.0".to_owned()
            ))
        );
        assert_eq!(
            read(&words("check mutation")),
            Err(Misused::NoSnapshot("mutation".to_owned()))
        );
        assert_eq!(
            read(&words("run nothing")),
            Err(Misused::NoJob("nothing".to_owned()))
        );
        assert_eq!(
            read(&words("again")),
            Err(Misused::NoCommand("again".to_owned()))
        );
        assert!(super::USAGE.starts_with("usage: cargo xtask schedule"));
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
        let (output, _kept) = Output::kept(false);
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
        atomos_testkit::repository::made(root, &[]);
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
            read(&["run".to_owned(), job.name.to_owned()]),
            Ok(Command::Run(job, Given::Recorded))
        );
        assert_eq!(
            read(&["check".to_owned(), job.name.to_owned()]),
            Err(Misused::NoSnapshot(job.name.to_owned()))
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

    /// Verifies: REQ-CI-6141. Technique: specification walk of the job's
    /// definition -- its command, its row of the table, its place and
    /// schedule -- and partition of what its check finds (the last run, two
    /// reds, a checkout of no table). Oracle: specification -- the release
    /// VM's daily job, installed by no gate machine, saying the last run
    /// or failing with each red said.
    #[test]
    fn the_budgets_judged_job_is_the_release_vm_s_daily_check_and_fails_on_each_red() {
        use crate::budgets::record::{Last, Unfound};
        let job = &super::BUDGETS_JUDGED;
        assert_eq!(job.command(), "cargo xtask schedule run budgets-judged");
        assert_eq!(
            read(&["run".to_owned(), job.name.to_owned()]),
            Ok(Command::Run(job, Given::Recorded))
        );
        assert_eq!(
            read(&["check".to_owned(), job.name.to_owned()]),
            Err(Misused::NoSnapshot(job.name.to_owned()))
        );
        assert!(table().contains(&format!(
            "| {} | `{}`: finds every absolute budget",
            job.title,
            job.command()
        )));
        assert_eq!(
            (job.place, job.schedule),
            (Place::ReleaseVm, Schedule::Every { hours: 24 })
        );
        assert!(
            installed(Path::new("/l"), Path::new("/u"))
                .iter()
                .all(|(path, _)| !path.to_string_lossy().contains(job.name))
        );
        let output = Output::new(false);
        let last = Last {
            ended: 1,
            age: std::time::Duration::from_hours(1),
            tree: "t".to_owned(),
            judged: 4,
            waiting: Vec::new(),
        };
        assert!(super::budgets_judged(Ok(last), &output).is_ok());
        let reds = vec![
            Unfound::Unplaced("no place".to_owned()),
            Unfound::Unlisted("no table".to_owned()),
        ];
        let failed = super::budgets_judged(Err(reds), &output).expect_err("two reds");
        assert_eq!(
            atomos_error::said(&failed),
            "2 finding(s) of the absolute budgets' record, each said above: every absolute \
             budget is judged on the release machine by stage 3's budgets step, at least once a \
             day (roadmap M0.503)"
        );
        // Run here, in the crate's directory, which holds no table.
        let here = super::run(job, &Given::Recorded, &Places::default(), &output);
        assert!(
            matches!(here, Err(super::Failed::Unjudged { count: 1 })),
            "{here:?}"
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
        let (output, _kept) = Output::kept(false);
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

    /// Verifies: REQ-CI-6147. Technique: state transition testing over the
    /// record -- none, one laid, one of an older line laid over, a place
    /// that cannot hold one. Oracle: specification -- each file of the
    /// schedule's code by its path, as this program was built from it; the
    /// record before replaced whole, nothing of it or of the laying left;
    /// a failure said with the record's path.
    #[test]
    fn the_install_records_the_schedule_s_code_whole_beside_the_program() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let libexec = directory.path().join("libexec");
        std::fs::create_dir_all(&libexec).expect("made");
        let record = libexec.join(super::RECORD);
        super::record(&libexec).expect("laid");
        assert_eq!(super::diverging(&record), Vec::<String>::new());
        for (path, bytes) in super::CODE {
            assert_eq!(std::fs::read(record.join(path)).expect("recorded"), bytes);
        }
        let mode =
            |path: &Path| std::fs::metadata(path).expect("there").permissions().mode() & 0o7777;
        assert_eq!(mode(&record), 0o755);
        assert_eq!(mode(&record.join(super::CODE[0].0)), 0o644);
        // One of an older line, with a file the schedule no longer has.
        std::fs::write(
            record.join("crates/atomos-ci/src/adopted.rs"),
            "//! an older reader\n",
        )
        .expect("written");
        std::fs::write(record.join("an older file"), "").expect("written");
        assert_eq!(
            super::diverging(&record),
            ["crates/atomos-ci/src/adopted.rs".to_owned()]
        );
        super::record(&libexec).expect("laid again");
        assert_eq!(super::diverging(&record), Vec::<String>::new());
        assert!(!record.join("an older file").exists());
        let names: Vec<String> = std::fs::read_dir(&libexec)
            .expect("listed")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert_eq!(names, [super::RECORD]);
        // What an install stopped before its exchange left goes.
        let left = libexec.join(format!(".{}-0123456789abcdef", super::RECORD));
        std::fs::create_dir_all(left.join("crates")).expect("made");
        super::record(&libexec).expect("laid again");
        assert!(!left.exists());
        assert_eq!(super::diverging(&record), Vec::<String>::new());
    }

    /// What the install cannot sweep, read or lay fails it with the name,
    /// never left unsaid: a leftover it may not remove (one an install by
    /// another user left), a place it may not list, one it may not write.
    #[test]
    fn the_install_fails_naming_what_it_cannot_sweep_read_or_lay() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let libexec = directory.path().join("libexec");
        std::fs::create_dir_all(&libexec).expect("made");
        let set = |path: &Path, mode: u32| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("set");
        };
        let failed =
            |libexec: &Path| atomos_error::said(&super::record(libexec).expect_err("refused"));
        let left = libexec.join(format!(".{}-0123456789abcdef", super::RECORD));
        let held = left.join("crates");
        std::fs::create_dir_all(&held).expect("made");
        std::fs::write(held.join("lib.rs"), "").expect("written");
        set(&held, 0o500);
        let said = failed(&libexec);
        set(&held, 0o755);
        assert!(
            said.starts_with(&format!("{} could not be removed: ", left.display())),
            "{said}"
        );
        assert!(left.exists());
        assert!(!libexec.join(super::RECORD).exists());
        std::fs::remove_dir_all(&left).expect("removed");
        set(&libexec, 0o300);
        let said = failed(&libexec);
        set(&libexec, 0o755);
        assert!(
            said.starts_with(&format!("{} could not be read: ", libexec.display())),
            "{said}"
        );
        set(&libexec, 0o500);
        let said = failed(&libexec);
        set(&libexec, 0o755);
        assert!(
            said.starts_with(&format!(
                "{} could not be written: ",
                libexec.join(super::RECORD).display()
            )),
            "{said}"
        );
        assert!(!libexec.join(super::RECORD).exists());
        super::record(&libexec).expect("laid");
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
            // So does the check of the absolute budgets' record (`cargo
            // xtask schedule run budgets-judged` on the release VM).
            "crates/atomos-ci/src/budgets",
            // What the machine keeps beside the biggest guest a tier boots,
            // the admission's one reckoning, which the host's tools read
            // the memory row by (measurement 0501): the driver's, shared.
            "crates/atomos-ci/src/admission/room",
            // And the guard of repeatable image steps (`cargo xtask
            // schedule run steps-compared` on QA's guard VM), whose
            // checkout is brought to the newest `develop` before each run.
            "crates/atomos-ci/src/steps",
            // Its record is kept, and read by its check, through the one
            // reader and writer of a machine's histories, as the budgets'
            // record is.
            "crates/atomos-ci/src/history",
            "crates/atomos-conformance/src/lib.rs",
            "crates/atomos-conformance/src/manifests",
            // The rule's reader of the records, never the register's.
            "crates/atomos-conformance/src/origin/attribution",
            "crates/atomos-conformance/src/origin/cases",
            "crates/atomos-conformance/src/origin/citations",
            "crates/atomos-conformance/src/origin/header",
            "crates/atomos-conformance/src/origin/items",
            "crates/atomos-conformance/src/origin/lines",
            "crates/atomos-conformance/src/origin/record",
            // The root of the crate the declaration's reader lies in: the
            // one error of a manifest TOML does not read, as
            // atomos-conformance's root is the rule's.
            "crates/atomos-cargo-workspace/src/lib.rs",
            // The one reader of the account databases, which the host's
            // tools read the person's subordinate ids by: a leaf beneath
            // the driver, as the package database's reader is.
            "crates/atomos-accounts/",
            "crates/atomos-debian/",
            "crates/atomos-directories/",
            "crates/atomos-elf/",
            "crates/atomos-error/",
            // The one codec of hexadecimal (decision 0053), which the
            // rule's reader of a record's digests reaches: a leaf beneath
            // the driver.
            "crates/atomos-hexadecimal/",
            "crates/atomos-json/",
            "crates/atomos-output/",
            "crates/atomos-syscall-process/",
            // The content digest of a tree, which the rule's half of the
            // register's file reaches -- a record's lines held to the bytes
            // they name -- and the register's reading never does: a leaf
            // beneath the driver.
            "crates/atomos-tree-digest/",
            "crates/atomos-tsv/",
            "crates/atomos-uri/",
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
            "crates/atomos-cargo-workspace/src/origin.rs",
            "crates/atomos-cargo-workspace/src/document.rs",
            "crates/atomos-conformance/src/origin/sums.rs",
            "crates/atomos-toolchain-file/src/lib.rs",
            "crates/atomos-cargo/src/configuration.rs",
            "crates/atomos-cargo/src/lock.rs",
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

    /// Verifies: REQ-TEST-225. Technique: equivalence with the release --
    /// the guard's job as its definition, its command line, the table and
    /// its check say it. Oracle: D-20261229-1656's release (build22 starts
    /// it at 23:30) and the coordinator's ruling on stepshare-review
    /// finding 3: its check reads the record it keeps, and says the last
    /// run it finds.
    #[test]
    fn the_guard_of_repeatable_steps_is_build22_s_at_23_30_and_checked_by_its_record() {
        let job = &super::STEPS_COMPARED;
        assert_eq!(job.command(), "cargo xtask schedule run steps-compared");
        assert_eq!(
            read(&["run".to_owned(), job.name.to_owned()]),
            Ok(Command::Run(job, Given::Recorded))
        );
        assert_eq!(
            read(&["check".to_owned(), job.name.to_owned()]),
            Ok(Command::CheckGuard),
            "the guard's record checked"
        );
        assert_eq!(
            (job.place, job.schedule),
            (
                Place::GuardVm,
                Schedule::Daily {
                    hour: 23,
                    minute: 30
                }
            )
        );
        assert_eq!(
            job.schedule.calendar().as_deref(),
            Some("*-*-* 23:30:00"),
            "the hour build22 starts it, as the release names it"
        );
        assert_eq!(job.schedule.cron().as_deref(), Some("30 23 * * *"));
        assert!(table().contains(
            "| daily at 23:30, and at once after a start that missed one \
             (`OnCalendar=*-*-* 23:30:00`, cron `30 23 * * *`) |"
        ));
        assert_eq!(job.place.said(), "QA's guard VM, `atomos-build22`");
        assert!(table().contains(
            "| Steps compared | `cargo xtask schedule run steps-compared`: the effect stage run \
             once on the newest `develop` sharing no image step"
        ));
        let (said, heard) = Output::kept(false);
        let last = crate::steps::Last {
            ended: 1,
            age: std::time::Duration::from_hours(2),
            tree: "a-tree".to_owned(),
        };
        assert!(super::guarded(Ok(last.clone()), &said).is_ok());
        assert!(heard.status().contains(&last.said()), "{}", heard.status());
        // The tree it ran on, by its name; one Git could not name kept
        // unsaid, and said.
        assert_eq!(super::tree_named(Ok("a-tree".to_owned()), &said), "a-tree");
        let refused = crate::repository::Error::Refused {
            asked: "git write-tree".to_owned(),
            said: "not a git repository".to_owned(),
        };
        assert_eq!(super::tree_named(Err(refused), &said), "-");
        assert!(
            heard
                .status()
                .contains("the tree the guard runs on could not be named, and is kept unsaid: "),
            "{}",
            heard.status()
        );
    }

    /// Verifies: REQ-TEST-225. Technique: decision table of the stage's end
    /// (passed, failed) against what its comparison holds (equal results,
    /// a difference, nothing), the stage a stand-in. Oracle:
    /// D-20261229-1656: the nightly run shares nothing and compares; a step
    /// whose result is not repeatable is red, said as written down; two
    /// equal digests pass; a guard that compared nothing passes nothing;
    /// each run is kept, and one that cannot be is red (stepshare-review
    /// finding 3).
    #[test]
    fn the_guard_of_repeatable_steps_runs_the_effect_stage_comparing_and_fails_a_difference() {
        use crate::process::Program;
        use crate::steps::{ALIKE, DIFFERENCES, RAN, Unrepeatable};
        let compared = |ran: &[&str], alike: &[&str], differences: &[&str]| {
            let directory = tempfile::tempdir().expect("a directory");
            for (folder, names) in [(RAN, ran), (ALIKE, alike), (DIFFERENCES, differences)] {
                std::fs::create_dir_all(directory.path().join(folder)).expect("a folder");
                for name in names {
                    std::fs::write(directory.path().join(folder).join(name), "differs\n")
                        .expect("noted");
                }
            }
            directory
        };
        let output = Output::kept(false).0;
        let history = tempfile::tempdir().expect("a history");
        let record = history.path().join(crate::steps::RECORD);
        let kept = || {
            crate::history::read_file(&record)
                .expect("read")
                .kept
                .iter()
                .map(|row| (row.name.clone(), row.tree.clone(), row.result.clone()))
                .collect::<Vec<_>>()
        };
        let (passes, fails) = (Program::new("/bin/true"), Program::new("/bin/false"));
        let equal = compared(&["aa.1", "aa.2"], &["aa.2"], &[]);
        assert!(super::steps_compared(equal.path(), &passes, (&record, "a-tree"), &output).is_ok());
        assert!(matches!(
            super::steps_compared(equal.path(), &fails, (&record, "a-tree"), &output),
            Err(super::Failed::Ended {
                stage: "effect",
                ..
            })
        ));
        let differing = compared(&["aa.1", "aa.2"], &[], &["aa.2"]);
        assert!(matches!(
            super::steps_compared(differing.path(), &passes, (&record, "a-tree"), &output),
            Err(super::Failed::Unrepeatable(Unrepeatable::Differ {
                count: 1
            }))
        ));
        assert!(
            matches!(
                super::steps_compared(differing.path(), &fails, (&record, "a-tree"), &output),
                Err(super::Failed::Ended {
                    stage: "effect",
                    ..
                })
            ),
            "the stage's failure said first"
        );
        let nothing = compared(&[], &[], &[]);
        assert!(matches!(
            super::steps_compared(nothing.path(), &passes, (&record, "a-tree"), &output),
            Err(super::Failed::Unrepeatable(Unrepeatable::Nothing))
        ));
        // Each run kept, whether its comparison found every repeated step
        // alike -- that of a stage that failed too -- and the check reads
        // the last.
        let (alike, not) = (crate::steps::COMPARED_ALIKE, crate::steps::UNCOMPARED);
        let row = |result: &str| {
            (
                "steps-compared".to_owned(),
                "a-tree".to_owned(),
                result.to_owned(),
            )
        };
        assert_eq!(
            kept(),
            [row(alike), row(alike), row(not), row(not), row(not)]
        );
        assert!(matches!(
            super::guarded(
                crate::steps::checked(&record, std::time::SystemTime::now()),
                &output
            ),
            Err(super::Failed::Unguarded(
                crate::steps::Unguarded::Uncompared { .. }
            ))
        ));
        // A run that cannot be kept is said, and fails a guard that passed.
        let unkeepable = history
            .path()
            .join("no-such-directory")
            .join("x")
            .join(crate::steps::RECORD);
        std::fs::write(history.path().join("no-such-directory"), "a file").expect("written");
        assert!(matches!(
            super::steps_compared(equal.path(), &passes, (&unkeepable, "a-tree"), &output),
            Err(super::Failed::Unkept(_))
        ));
        assert!(
            matches!(
                super::steps_compared(equal.path(), &fails, (&unkeepable, "a-tree"), &output),
                Err(super::Failed::Ended { .. })
            ),
            "the stage's failure said first"
        );
    }

    /// Verifies: REQ-DEP-269, REQ-DEP-274. Technique: scenario -- the
    /// upstream watch's job as its definition, its units and the table say
    /// it; a run without a home has no state; the watch, a program of its
    /// own, started by cargo in the checkout with the home, its status the
    /// job's. Oracle: specification (decision 0125 section 6, decision
    /// 0147: never a silent pass on a source not read; decision 0200 as
    /// amended 2026-12-30).
    #[test]
    fn the_upstream_watch_is_the_router_s_daily_job_and_fails_on_a_source_not_read() {
        let job = &super::UPSTREAM_WATCH;
        assert_eq!(job.command(), "cargo xtask schedule run upstream-watch");
        // Run as the job runs, with no home to keep its state beneath.
        assert!(matches!(
            super::run(
                job,
                &Given::Recorded,
                &Places::default(),
                &Output::kept(false).0
            ),
            Err(super::Failed::Homeless)
        ));
        assert_eq!(
            read(&["run".to_owned(), job.name.to_owned()]),
            Ok(Command::Run(job, Given::Recorded))
        );
        assert_eq!(
            read(&["check".to_owned(), job.name.to_owned()]),
            Err(Misused::NoSnapshot(job.name.to_owned()))
        );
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
        // The watch is a program of its own, started by cargo in the
        // checkout with the home: a stand-in of cargo says what it was
        // asked, and its status is the job's.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().to_owned();
        let cargo = root.join("cargo");
        let ending = |status: u8| {
            atomos_testkit::executable::write(
                &cargo,
                format!("#!/bin/sh\necho \"$* in $PWD\" > asked\nexit {status}\n"),
                0o755,
            );
        };
        ending(0);
        assert!(matches!(
            super::watched(Program::new(&cargo), &root, None),
            Err(super::Failed::Homeless)
        ));
        let home = root.join("home");
        super::watched(Program::new(&cargo), &root, Some(&home)).expect("watched");
        assert_eq!(
            std::fs::read_to_string(root.join("asked")).expect("asked"),
            format!(
                "run --quiet --locked --package atomos-watch -- {} in {}\n",
                home.display(),
                root.display()
            )
        );
        ending(1);
        let failed = super::watched(Program::new(&cargo), &root, Some(&home)).expect_err("failed");
        assert!(matches!(failed, super::Failed::Unwatched { status: 1 }));
        assert_eq!(super::handed_on(&failed), std::process::ExitCode::FAILURE);
        assert_eq!(
            super::handed_on(&super::Failed::Unwatched { status: 3 }),
            std::process::ExitCode::from(3)
        );
        assert_eq!(
            super::handed_on(&super::Failed::Homeless),
            std::process::ExitCode::FAILURE
        );
        // An item said read by a person: the watch's program asked with
        // its command, the home and the item, its status the command's.
        let item = ["Cargo.lock", "syn", "2.0.1"].map(str::to_owned);
        assert!(matches!(
            super::read_item(Program::new(&cargo), &root, None, &item),
            Err(super::Failed::Homeless)
        ));
        let failed =
            super::read_item(Program::new(&cargo), &root, Some(&home), &item).expect_err("failed");
        assert!(matches!(failed, super::Failed::NotSaidRead { status: 1 }));
        assert_eq!(super::handed_on(&failed), std::process::ExitCode::FAILURE);
        ending(0);
        super::read_item(Program::new(&cargo), &root, Some(&home), &item).expect("said read");
        assert_eq!(
            std::fs::read_to_string(root.join("asked")).expect("asked"),
            format!(
                "run --quiet --locked --package atomos-watch -- read-item {} Cargo.lock syn \
                 2.0.1 in {}\n",
                home.display(),
                root.display()
            )
        );
    }

    /// Verifies: REQ-CI-6118. Technique: state transition over a stage's
    /// job -- the pinned release held, the stage passing and failing, then
    /// the release lacking with no way to install it. Oracle: specification
    /// -- the stage runs in the checkout under the release it pins alone,
    /// and a job that cannot have that release runs nothing, said.
    #[test]
    fn a_stage_s_job_runs_under_the_release_its_checkout_pins_or_not_at_all() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().to_owned();
        std::fs::create_dir_all(root.join("ci")).expect("made");
        std::fs::write(
            root.join("ci/tools.tsv"),
            "# kind: data\n# columns:\tkind\tname\tversion\tstages\tused by\twhy\n\
             toolchain\trust\t-\tall\tci/host-setup.sh\tthe pin\n",
        )
        .expect("written");
        std::fs::write(
            root.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.101.0\"\n",
        )
        .expect("written");
        let components =
            root.join("rustup/toolchains/1.101.0-x86_64-unknown-linux-gnu/lib/rustlib");
        std::fs::create_dir_all(&components).expect("made");
        std::fs::write(components.join("components"), "rustc\n").expect("written");
        let program = root.join("task");
        let task = |status: u8| {
            atomos_testkit::executable::write(
                &program,
                format!(
                    "#!/bin/sh\necho \"$* under $RUSTUP_TOOLCHAIN ${{RUSTUP_AUTO_INSTALL}} in $PWD\" > ran\nexit {status}\n"
                ),
                0o755,
            );
        };
        let look = || crate::tools::Host {
            pin: crate::tools::Pin::of(&root),
            rustup_home: Some(root.join("rustup")),
            ..crate::tools::Host::default()
        };
        let output = Output::new(false);
        task(0);
        super::staged(&program, &root, crate::model::Stage::Fuzz, &output, &look).expect("ran");
        assert_eq!(
            std::fs::read_to_string(root.join("ran")).expect("ran"),
            format!("ci fuzz under 1.101.0 0 in {}\n", root.display())
        );
        task(3);
        let failed = super::staged(
            &program,
            &root,
            crate::model::Stage::Coverage,
            &output,
            &look,
        )
        .expect_err("failed");
        assert_eq!(
            failed.to_string(),
            "cargo xtask ci coverage ended with status 3"
        );
        // The release gone, and no rustup to install it: nothing runs.
        std::fs::remove_file(root.join("ran")).expect("removed");
        std::fs::remove_file(components.join("components")).expect("removed");
        let failed = super::staged(&program, &root, crate::model::Stage::Fuzz, &output, &look)
            .expect_err("unprovided");
        assert_eq!(
            atomos_error::said(&failed),
            "the job's stage fuzz could not have what it builds with, so it ran nothing: rustup, \
             which the setup runs, is not found along PATH"
        );
        assert!(!root.join("ran").exists(), "the stage did not run");
        // A program that cannot be started: said so.
        std::fs::write(components.join("components"), "rustc\n").expect("written");
        let failed = super::staged(
            &root.join("nowhere"),
            &root,
            crate::model::Stage::Fuzz,
            &output,
            &look,
        )
        .expect_err("not started");
        assert!(
            atomos_error::said(&failed).starts_with("the stage's run could not be started: "),
            "{}",
            atomos_error::said(&failed)
        );
        // Every job of a stage is one of these.
        assert_eq!(
            JOBS.iter()
                .filter_map(|job| match job.work {
                    Work::Stage(stage) => Some(stage.word()),
                    _ => None,
                })
                .collect::<Vec<_>>(),
            ["fuzz", "sanitizers"]
        );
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
