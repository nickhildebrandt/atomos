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

use atomos_output::Output;
use atomos_syscall_process::replacement::{Attributes, Existing, replace};
use jiff::Timestamp;

use crate::process::Program;
use crate::snapshot::adopted::Given;
use crate::snapshot::{self, Kind, Places};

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
    /// The test laptop, whose TPM holds the release key.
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
            Self::TestLaptop => "the test laptop, whose TPM holds the release key",
        }
    }
}

/// What a job runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Work {
    /// A snapshot refreshed ([`crate::snapshot::refresh`]).
    Refresh(Kind),
    /// A stage of the pipeline, by its name, outside every tier.
    Stage(&'static str),
    /// A step of the release lane, its command as a person types it: run
    /// by its own units where it runs (`ci/jobs/atomos-release-*`, decision
    /// 0115), never by `schedule run`.
    Lane(&'static str),
    /// The looks of the register of technology choices counted, in the
    /// commit of the checkout the job runs in: each row looked at too long
    /// ago said ([`atomos_conformance::technology_register::lapsed`]) --
    /// the lapse a date makes, which no gate refuses (C-TECHNOLOGY-2).
    Looks,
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
            Work::Refresh(_) | Work::Looks => format!("cargo xtask schedule run {}", self.name),
            Work::Stage(stage) => format!("cargo xtask ci {stage}"),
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

/// The release built anew by a second builder (decision 0115).
pub const RELEASE_REBUILD: Job = Job {
    name: "release-rebuild",
    title: "Release rebuild",
    does: "in a checkout kept at `main`'s newest state: compiled anew, the surroundings changed on purpose, outside the release VM's operators (`ci/jobs/atomos-release-rebuild.{service,timer}`; roadmap M2.8, M2.10)",
    work: Work::Lane(
        "cargo xtask release build --environment changed main ~/.local/state/atomos-release/rebuilds",
    ),
    schedule: Schedule::Every { hours: 6 },
    needs: "a checkout of `main`, the network to fetch its sources",
    place: Place::RouterVm,
};

/// What differs between the two builds of a refused candidate.
pub const RELEASE_EVIDENCE: Job = Job {
    name: "release-evidence",
    title: "Release evidence",
    does: "the rebuild's named artefact fetched beside the release VM's own: diffoscope's report, bounded, never where the key is (`ci/jobs/atomos-release-evidence@.service`, the commit its instance)",
    work: Work::Lane(
        "cargo xtask release compare --evidence <builds>/<commit>.evidence <builds>/<commit> <fetched>/<commit>",
    ),
    schedule: Schedule::Upon("once the signing machine refused a candidate"),
    needs: "diffoscope (`diffoscope-minimal`)",
    place: Place::ReleaseVm,
};

/// The release signed where both builds agree.
pub const RELEASE_SIGNATURE: Job = Job {
    name: "release-signature",
    title: "Release signature",
    does: "both builds' `SHA256SUMS` and `provenance.json` fetched; answered by `cargo xtask release sign` through its path unit (`ci/jobs/atomos-release-sign.{path,service}`, `ci/jobs/tmpfiles.d/`, `ci/jobs/sysusers.d/`); held until the release set is a root of the epoch generator",
    work: Work::Lane(
        "cargo xtask release request <commit> <first> <second> /var/lib/atomos-release-sign",
    ),
    schedule: Schedule::Upon("once both builds of a candidate are there"),
    needs: "the release key in the laptop's TPM",
    place: Place::TestLaptop,
};

/// Every scheduled job, in the order the table says them.
pub const JOBS: [Job; 9] = [
    FUZZING,
    MUTATION,
    ADVISORY_SNAPSHOT,
    TOOLCHAIN_SNAPSHOT,
    TECHNOLOGY_CHOICES,
    RELEASE_BUILD,
    RELEASE_REBUILD,
    RELEASE_EVIDENCE,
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

/// What `cargo xtask schedule` is asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// The jobs, as the table says them.
    List,
    /// A job run now, here; the advisories' refresh given a checkout or a
    /// lock of adopted crates.
    Run(&'static Job, Given),
    /// A snapshot judged: whether it is current.
    Check(Kind),
    /// This machine's jobs installed for the person, under systemd.
    Install,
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
    /// A stage's run failed.
    #[error("cargo xtask ci {stage} ended with status {status}")]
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
    /// The program the timers run is not this one: where this one keeps
    /// its snapshots elsewhere, the timers refresh a place no run reads.
    #[error(
        "the timers run {}, which is not this program: reinstall them with cargo xtask schedule install",
        .0.display()
    )]
    Outdated(PathBuf),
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
    match arguments
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        [] | ["list"] => Ok(Command::List),
        ["run", name] => job(name).map(|job| Command::Run(job, Given::Recorded)),
        ["run", name, "--adopted", lock, release] if advisories(name) => {
            if atomos_toolchain_file::is_release(release) {
                Ok(Command::Run(
                    &ADVISORY_SNAPSHOT,
                    Given::Handed {
                        lock: PathBuf::from(lock),
                        release: (*release).to_owned(),
                    },
                ))
            } else {
                Err(Misused::NoRelease((*release).to_owned()))
            }
        }
        ["run", name, checkout] if advisories(name) && !checkout.starts_with('-') => Ok(
            Command::Run(&ADVISORY_SNAPSHOT, Given::Checkout(PathBuf::from(checkout))),
        ),
        ["check", name] => match job(name)?.work {
            Work::Refresh(kind) => Ok(Command::Check(kind)),
            Work::Stage(_) | Work::Lane(_) | Work::Looks => {
                Err(Misused::NoSnapshot((*name).to_owned()))
            }
        },
        ["install"] => Ok(Command::Install),
        _ => Err(Misused::NoCommand(arguments.join(" "))),
    }
}

/// What `cargo xtask schedule help` says.
pub const USAGE: &str = "usage: cargo xtask schedule [list | run <job> | check <job> | install]\n\n\
    \x20 list           the CI's scheduled jobs, each defined once (docs/ci.md, \"Scheduled jobs\")\n\
    \x20 run <job>      the job, here and now\n\
    \x20 run advisory-snapshot <checkout>\n\
    \x20                the same, the index entries of the crates the checkout's adopted code\n\
    \x20                follows recorded and kept, fetched with the Rust release it pins\n\
    \x20 run advisory-snapshot --adopted <lock> <release>\n\
    \x20                the same with a lock as cargo xtask adopted lock writes it and a release\n\
    \x20                in place of a checkout's: for a machine's own account\n\
    \x20 check <job>    whether the snapshot the job keeps is current, and its timer runs this\n\
    \x20                program; exit 1 where either is not\n\
    \x20 install        this machine's jobs as systemd user timers, the task program copied\n\
    \x20                to ~/.local/libexec/atomos so that no checkout need stay in place\n";

/// `cargo xtask schedule`: what the process exits with.
pub fn main(arguments: &[String]) -> ExitCode {
    let output = Output::new(false);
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
            atomos_output::answer(&table());
            Ok(())
        }
        Command::Run(job, given) => run(job, &given, &places, &output),
        Command::Check(kind) => checked(kind, &places, &output),
        Command::Install => install(&places, &output),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(failed) => {
            output.error(&atomos_error::said(&failed));
            ExitCode::FAILURE
        }
    }
}

/// `job` run now, the advisories' refresh `given` what it is given.
fn run(job: &Job, given: &Given, places: &Places, output: &Output) -> Result<(), Failed> {
    match job.work {
        Work::Refresh(kind) => {
            for said in snapshot::refresh(kind, places.of(kind).as_deref(), given)? {
                output.note(&said);
            }
            Ok(())
        }
        Work::Stage(stage) => {
            let ran = Program::new(std::env::current_exe().map_err(Failed::Program)?)
                .args(["ci", stage])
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

/// `kind`'s snapshot judged, and the program its timer runs held to be
/// this one: a timer that runs another refreshes what that one reads, and
/// a run of this one goes red a day later with nothing to say why.
fn checked(kind: Kind, places: &Places, output: &Output) -> Result<(), Failed> {
    let current = snapshot::check(kind, places.of(kind).as_deref(), Timestamp::now())?;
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
    let units = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|value| !value.is_empty())
        .map_or_else(|| home.join(".config"), PathBuf::from)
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
    use std::path::Path;

    use atomos_output::Output;

    use super::{
        Command, JOBS, Job, Misused, Place, Schedule, Work, installed, named, of, read, service,
        table, timer,
    };
    use crate::rules::tests::git;
    use crate::snapshot::adopted::Given;
    use crate::snapshot::{Kind, Places};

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

    #[test]
    fn every_job_is_named_once_and_found_by_its_name() {
        for (index, job) in JOBS.iter().enumerate() {
            assert_eq!(named(job.name), Some(job));
            assert!(JOBS[..index].iter().all(|other| other.name != job.name));
        }
        assert_eq!(named("nothing"), None);
        assert_eq!(
            named("fuzzing").map(super::Job::command).as_deref(),
            Some("cargo xtask ci fuzz")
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
            timer.contains("\nOnCalendar=00/6:00\n")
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
        assert!(table.contains("every 6 hours, and at once after a start that missed one (`OnCalendar=00/6:00`, cron `0 */6 * * *`)"));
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
            lane.iter().map(|job| job.name).collect::<Vec<_>>(),
            [
                "release-build",
                "release-rebuild",
                "release-evidence",
                "release-signature"
            ]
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
        // The rebuild's timer is the release lane's own unit: its times are
        // the definition's.
        let rebuild = include_str!("../../../ci/jobs/atomos-release-rebuild.timer");
        let calendar = super::RELEASE_REBUILD
            .schedule
            .calendar()
            .expect("a job of times");
        assert!(
            rebuild.contains(&format!("\nOnCalendar={calendar}\n")),
            "{rebuild}"
        );
        assert_eq!(Schedule::Upon("once").calendar(), None);
        assert_eq!(Schedule::Upon("once").cron(), None);
        assert!(table.contains("| the release VM, `atomos-build4` |"));
        assert!(table.contains("| the test laptop, whose TPM holds the release key |"));
        assert!(table.contains("| once both builds of a candidate are there |"));
    }

    /// Verifies: REQ-CI-6, REQ-CI-16. Technique: syntax -- each command,
    /// the advisories' refresh given a checkout or a lock and a release, a
    /// release that is none, a job of no snapshot checked, a job there is
    /// none of, words of no command. Oracle: specification -- the usage.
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
            read(&words("run advisory-snapshot --adopted a.lock 1.101.0")),
            Ok(Command::Run(
                &super::ADVISORY_SNAPSHOT,
                Given::Handed {
                    lock: "a.lock".into(),
                    release: "1.101.0".to_owned()
                }
            ))
        );
        assert_eq!(
            read(&words("run advisory-snapshot --adopted a.lock 1.x")),
            Err(Misused::NoRelease("1.x".to_owned()))
        );
        for line in [
            "run toolchain-snapshot .",
            "run advisory-snapshot --adopted",
            "run advisory-snapshot --adopted a.lock",
            "run fuzzing --adopted a.lock 1.1.1",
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

    #[test]
    fn docs_ci_md_says_the_table_of_the_definition() {
        // Oracle: the definition. docs/ci.md holds the table whole between
        // its markers; ATOMOS_BLESS=1 writes it there.
        let page = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/ci.md");
        let text = std::fs::read_to_string(&page).expect("docs/ci.md");
        let (begin, end) = ("<!-- schedule: begin -->\n", "<!-- schedule: end -->");
        let start = text.find(begin).expect("the table's first marker") + begin.len();
        let stop = start + text[start..].find(end).expect("the table's last marker");
        let wanted = table();
        if atomos_testkit::golden::Mode::asked().blesses() {
            let blessed = format!("{}{wanted}{}", &text[..start], &text[stop..]);
            std::fs::write(&page, blessed).expect("blessed");
            return;
        }
        assert_eq!(
            &text[start..stop],
            wanted,
            "docs/ci.md's table of scheduled jobs; ATOMOS_BLESS=1 writes it"
        );
    }
}
