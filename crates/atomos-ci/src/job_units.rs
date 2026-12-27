// SPDX-License-Identifier: Apache-2.0

//! The CI's scheduled jobs' systemd user units, each written from the one
//! typed form of a unit (`atomos_unit_file::written`) and rendered by it:
//! the units of the jobs whose definition ([`crate::schedule`]) says the
//! schedule writes them -- the gate machines', which `cargo xtask schedule
//! install` lays, and the router's, which `cargo xtask build units` lays
//! for its place to install. Each is bounded by its job's own run as
//! measured where it runs (measurement 0569): a run that hangs is ended at
//! its deadline (`TimeoutStartSec=`), one that grows without end at its
//! memory's ceiling (`MemoryMax=`), and the job's timer starts the next.
//! No service restarts without end: three starts within an hour are a
//! loop, which systemd ends (`StartLimitIntervalSec=`, `StartLimitBurst=`).
//! Beside the service of every job whose liveness the upstream watch
//! judges -- whoever wrote the service -- a drop-in records each run's
//! start and end where it runs ([`drop_in`]; [`crate::liveness::ends`]).
//!
//! The units of the CI's own machines are user units no image carries:
//! the units of an image are another's, written with §12's baseline by
//! `atomos-modules`, and the repository's rule of the one unit writer
//! (C-HARDENING-2) excepts this file alone of the driver.

use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_output::Output;
use atomos_syscall_process::replacement::{Attributes, Existing, replace};
use atomos_unit_file::written::{Part, Unit, Unsaid, Unsayable, command_line, literal};

use crate::schedule::{Failed, INSTALLED, JOBS, Job, Place};

/// How a job's units start it, where the schedule writes them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Runner {
    /// The copy of the task program `cargo xtask schedule install` lays in
    /// `~/.local/libexec/atomos`, so that no checkout need stay in place:
    /// a gate machine's.
    Installed,
    /// `cargo xtask` in the person's own checkout of `develop` at
    /// `~/atomos-develop/atomos`, brought to the newest `develop` of
    /// `~/atomos.bundle` before each run -- the task program built anew
    /// where `develop` moved --, and yielding to the place's fuzzing and
    /// mutants, which run at nice 10: the router's VM's.
    Develop,
}

/// A job's units as the schedule writes them: how they start it, and its
/// run as measured, which bounds each of its runs in time and memory
/// ([`Measured::deadline`], [`Measured::ceiling`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Units {
    /// How they start the job.
    pub runner: Runner,
    /// Its run, as measured where it runs.
    pub measured: Measured,
}

/// A job's run as measured where it runs, its unit's whole as systemd
/// counts it at the run's end (`Consumed ..., <peak> memory peak`): the
/// longest of the runs measured, and the highest memory peak among them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Measured {
    /// The longest run, from its unit's start to its end.
    pub time: Duration,
    /// The highest memory peak of its unit's control group, in MiB, the
    /// page cache its files took included.
    pub memory: u64,
    /// The measurement that records the runs.
    pub measurement: &'static str,
}

/// How many times its longest measured run a run of a job may take before
/// its unit ends it: the runs of one job spread twelvefold between the gate
/// machines and from one run to the next (the advisory snapshot's 24 runs
/// on nine machines, 1 to 12 s, measurement 0569), the network's answer
/// the part that varies, so that a deadline ten times the longest ends a
/// run that hangs and none the network only slows.
const TIME_MARGIN: u32 = 10;

/// How many times its highest measured memory peak a run of a job may hold
/// before the kernel ends it: twice, as the peak counts the page cache too,
/// which the kernel takes back at the ceiling before it ends anything.
const MEMORY_MARGIN: u64 = 2;

impl Measured {
    /// The deadline of each run, `TimeoutStartSec=`: `TIME_MARGIN` times
    /// the longest run, in whole seconds, rounded up -- and a second at
    /// least, as systemd reads none as no deadline at all.
    #[must_use]
    pub fn deadline(self) -> Duration {
        let deadline = self.time.saturating_mul(TIME_MARGIN);
        let seconds = deadline
            .as_secs()
            .saturating_add(u64::from(deadline.subsec_nanos() > 0));
        Duration::from_secs(seconds.max(1))
    }

    /// The memory each run may hold, `MemoryMax=`, in MiB: `MEMORY_MARGIN`
    /// times the highest peak -- of a MiB at least, as none would hold
    /// nothing.
    #[must_use]
    pub fn ceiling(self) -> u64 {
        self.memory.max(1).saturating_mul(MEMORY_MARGIN)
    }
}

/// The advisory snapshot's units ([`crate::schedule::ADVISORY_SNAPSHOT`]):
/// the gate machines' copy of the program, its 24 runs on nine machines 1
/// to 12 s and at most 196 MiB (measurement 0569).
pub const ADVISORIES: Units = Units {
    runner: Runner::Installed,
    measured: Measured {
        time: Duration::from_secs(12),
        memory: 196,
        measurement: "0569",
    },
};

/// The toolchain snapshot's units ([`crate::schedule::TOOLCHAIN_SNAPSHOT`]):
/// the gate machines' copy of the program, its 24 runs up to 6 s and 275 MiB
/// (measurement 0569).
pub const TOOLCHAIN: Units = Units {
    runner: Runner::Installed,
    measured: Measured {
        time: Duration::from_secs(6),
        memory: 275,
        measurement: "0569",
    },
};

/// The upstream watch's units ([`crate::schedule::UPSTREAM_WATCH`]): the
/// router's checkout of `develop`.
pub const WATCH: Units = Units {
    runner: Runner::Develop,
    measured: Measured {
        // The router's first run, 5 min 10 s with its first clones of
        // every upstream, after a build of the task program from
        // nothing at the router's six processors: 150 s on
        // atomos-build8, 3.5 times as long on the router's
        // (measurement 0390), its peak 4.5 GiB. The build's part
        // is carried over, not timed on the router; beside the
        // router's fuzzing loop, at a quarter of its processors, it
        // would take about 2,100 s, still a quarter of the deadline.
        time: Duration::from_secs(310 + 525),
        memory: 4608,
        measurement: "0569",
    },
};

/// The name of the drop-in [`drop_in`] writes, in each judged job's
/// service's directory of drop-ins (`atomos-<job>.service.d/`).
pub const DROP_IN: &str = "ended.conf";

/// The time within which [`START_BURST`] starts of a job's service are a
/// loop: a job its timer starts runs once in its period.
const START_INTERVAL: &str = "1h";

/// How many starts within [`START_INTERVAL`] systemd allows a job's
/// service before it ends the loop, the service failed with
/// `start-limit-hit`, as the machine's reading of its jobs reads it.
const START_BURST: &str = "3";

/// The reading of a machine's jobs' units ([`crate::schedule::JOBS_READ`]):
/// the gate machines' copy of the program, its six runs 43 to 72 ms and at
/// most 6.2 MiB, rounded up to a second and 7 MiB (measurement 0569, as
/// amended 2027-01-01).
pub const READING: Units = Units {
    runner: Runner::Installed,
    measured: Measured {
        time: Duration::from_secs(1),
        memory: 7,
        measurement: "0569",
    },
};

/// What every unit the schedule writes says first: where its text comes
/// from.
const WRITTEN_BY: &str = "Written by cargo xtask schedule from the one definition of the CI's \
     scheduled jobs (atomos_ci::schedule; docs/ci.md, \"Scheduled jobs\"): change it there.";

/// The `PATH` a job runs with: the person's cargo first.
const SEARCHED: &str = "PATH=%h/.cargo/bin:/usr/local/bin:/usr/bin:/bin";

/// Where a [`Runner::Develop`] job's checkout of `develop` lies, as systemd
/// names the person's home (`%h`).
const DEVELOP: &str = "%h/atomos-develop/atomos";

/// The bundle of `develop` QA refreshes whenever `develop` moves, which a
/// [`Runner::Develop`] job's checkout is brought to before each run.
const BUNDLE: &str = "%h/atomos.bundle";

/// The nice level a [`Runner::Develop`] job yields at: past the router's
/// fuzzing and mutants, which run at 10.
const YIELDING: &str = "15";

/// The systemd user units of `job` -- its service, and its timer where its
/// schedule is one of times -- each by its file's name, written from their
/// typed form; `program` is the copy of the task program the service of a
/// [`Runner::Installed`] job runs, where one is laid. None where the job's
/// units are not the schedule's, or start a copy of the program and none is
/// named: those are `cargo xtask schedule install`'s, which lays the copy
/// beside them.
///
/// # Errors
///
/// [`Unsayable`] where `program` is no path a unit's line carries as it is
/// -- one that is not UTF-8, whose assignment systemd ignores --, or the
/// job's title spans lines.
pub fn units(job: &Job, program: Option<&Path>) -> Result<Vec<(String, String)>, Unsayable> {
    let Some(units) = job.units else {
        return Ok(Vec::new());
    };
    let Some(service) = service(job, units, program)? else {
        return Ok(Vec::new());
    };
    let mut files = vec![(format!("{}.service", job.unit()), service.text()?)];
    if let Some(timer) = timer(job) {
        files.push((format!("{}.timer", job.unit()), timer.text()?));
    }
    Ok(files)
}

/// The section `[Unit]` every unit of `job` opens with: what it is, its
/// title read as written, no `%` of it a specifier.
fn described(job: &Job) -> Part {
    let mut part = Part::new("Unit");
    part.directive("Description", literal(&format!("atomos CI: {}", job.title)));
    part
}

/// The typed form of the systemd user service that runs `job` as `units`
/// say, `program` the task program an installed job runs: a oneshot
/// ended, and failed, past its deadline or its memory's ceiling, both from
/// its measured run. It names no system unit to wait for: a person's
/// manager has none (`network-online.target` is not found there). None for
/// an installed job where no program is named.
///
/// # Errors
///
/// [`Unsayable`] where `program` is not UTF-8.
fn service(job: &Job, units: Units, program: Option<&Path>) -> Result<Option<Unit>, Unsayable> {
    let mut service = Part::new("Service");
    service.directive("Type", "oneshot");
    match units.runner {
        Runner::Installed => {
            let Some(program) = program else {
                return Ok(None);
            };
            let Some(program) = program.to_str() else {
                return Err(Unsayable {
                    section: "Service".to_owned(),
                    what: Unsaid::Value {
                        name: "ExecStart".to_owned(),
                        value: program.display().to_string(),
                    },
                });
            };
            let run = [program, "schedule", "run", job.name].map(str::to_owned);
            service
                .directive("Environment", SEARCHED)
                .directive("ExecStart", command_line(&run));
        }
        // Written as they stand, not through the quoting of a word: their
        // `%h` is the specifier of the person's home, which the quoting
        // would double, and the rest are words of the definition that need
        // none.
        Runner::Develop => {
            service
                .directive("WorkingDirectory", DEVELOP)
                .directive("Environment", SEARCHED)
                .directive(
                    "ExecStartPre",
                    format!("/usr/bin/git -C {DEVELOP} pull --ff-only --quiet {BUNDLE} develop"),
                )
                .directive("ExecStart", format!("%h/.cargo/bin/{}", job.command()));
        }
    }
    let measured = units.measured;
    service
        .comment(format!(
            "{TIME_MARGIN} times its longest run measured, {:?} (measurement {}): a run",
            measured.time, measured.measurement
        ))
        .comment("that hangs is ended and fails, and the timer starts the next.")
        .directive(
            "TimeoutStartSec",
            format!("{}s", measured.deadline().as_secs()),
        )
        .comment(format!(
            "{MEMORY_MARGIN} times its highest memory peak measured, {} MiB, page cache and all.",
            measured.memory
        ))
        .directive("MemoryMax", format!("{}M", measured.ceiling()));
    if units.runner == Runner::Develop {
        service.directive("Nice", YIELDING);
    }
    let mut described = described(job);
    described
        .comment("A job its timer starts runs once in its period: three starts within an")
        .comment("hour are a loop, which systemd ends, the service failed with")
        .comment("`start-limit-hit`, as the machine's reading of its jobs reads it.")
        .directive("StartLimitIntervalSec", START_INTERVAL)
        .directive("StartLimitBurst", START_BURST);
    let mut unit = Unit::new();
    unit.opening(WRITTEN_BY).push(described).push(service);
    Ok(Some(unit))
}

/// The typed form of the drop-in by which `job`'s service -- whoever wrote
/// it, the schedule or the coordinator, for a job of another place --
/// records each run's start and end with `program`, the task program the
/// install copied: `cargo xtask __schedule began <job>` as its
/// `ExecCondition=`, before anything of the run, and `cargo xtask
/// __schedule ended <job>` as its `ExecStopPost=`, after a clean end, a failure and a
/// stop at the machine's shutdown alike, where systemd starts no other
/// unit. A failure of either is said in the journal and never the run's
/// own (`-`).
///
/// # Errors
///
/// [`Unsayable`] where `program` is no path a unit's line carries as it is.
pub fn drop_in(job: &Job, program: &Path) -> Result<String, Unsayable> {
    let Some(program) = program.to_str() else {
        return Err(Unsayable {
            section: "Service".to_owned(),
            what: Unsaid::Value {
                name: "ExecStopPost".to_owned(),
                value: program.display().to_string(),
            },
        });
    };
    let line = |command: &str| {
        format!(
            "-{}",
            command_line(&[program, "__schedule", command, job.name].map(str::to_owned))
        )
    };
    let mut service = Part::new("Service");
    service
        .comment("The run's start -- the journal's cursor, after which its end reads the")
        .comment("run's own lines -- before anything of the run, as its condition.")
        .directive("ExecCondition", line("began"))
        .comment("Its end after a failure, and at the machine's shutdown too.")
        .directive("ExecStopPost", line("ended"));
    let mut unit = Unit::new();
    unit.opening(WRITTEN_BY).push(service);
    unit.text()
}

/// The drop-ins that record each run ([`drop_in`]), each beside a judged
/// job's service in `directory`, run by the copy of the task program in
/// `libexec`: of every such job where `gate` -- what [`installed`] writes on
/// a gate machine -- and of the jobs of no gate machine's place alone where
/// it is not: what `cargo xtask schedule install --drop-ins` writes on the
/// router's VM, whose disk holds the router's jobs alone (decision 0059 as
/// amended 2026-12-28), so that no gate machine's job is laid there in part.
///
/// # Errors
///
/// [`Unsayable`] where `libexec` is no path a unit's line carries as it is.
pub fn drop_ins(
    libexec: &Path,
    directory: &Path,
    gate: bool,
) -> Result<Vec<(PathBuf, String)>, Unsayable> {
    let program = libexec.join(INSTALLED);
    let mut files = Vec::new();
    for job in JOBS
        .iter()
        .filter(|job| crate::liveness::judges(job))
        .filter(|job| gate || job.place != Place::GateMachines)
    {
        files.push((
            directory
                .join(format!("{}.service.d", job.unit()))
                .join(DROP_IN),
            drop_in(job, &program)?,
        ));
    }
    Ok(files)
}

/// The typed form of the systemd user timer that starts `job`, where its
/// schedule is one of times: at once after a start that missed one.
fn timer(job: &Job) -> Option<Unit> {
    let calendar = job.schedule.calendar()?;
    let mut timer = Part::new("Timer");
    timer
        .directive("OnCalendar", calendar)
        .directive("RandomizedDelaySec", "15min")
        .directive("Persistent", "true");
    let mut install = Part::new("Install");
    install.directive("WantedBy", "timers.target");
    let mut unit = Unit::new();
    unit.opening(WRITTEN_BY)
        .push(described(job))
        .push(timer)
        .push(install);
    Some(unit)
}

/// What installing the jobs of this machine writes, by its path: each gate
/// machine's job's units ([`units`]) in `directory`, its service running
/// the task program copied to `libexec`; and beside the service of every
/// job whose liveness the watch judges, the drop-in that records its runs
/// ([`drop_ins`]).
///
/// # Errors
///
/// [`Unsayable`] where `libexec` is no path a unit's line carries as it is.
pub fn installed(libexec: &Path, directory: &Path) -> Result<Vec<(PathBuf, String)>, Unsayable> {
    let program = libexec.join(INSTALLED);
    let mut files = Vec::new();
    for job in JOBS.iter().filter(|job| job.place == Place::GateMachines) {
        for (name, text) in units(job, Some(&program))? {
            files.push((directory.join(name), text));
        }
    }
    files.extend(drop_ins(libexec, directory, true)?);
    Ok(files)
}

/// `job`'s units ([`units`]) laid in `directory`, made where it is not
/// there, each file whole, for the place the job runs on to install: units
/// that name the person's home as systemd does (`%h`), none of a copy of
/// the program, which `install` alone lays ([`crate::schedule::read`]
/// admits no such job).
pub(crate) fn laid(job: &Job, directory: &Path, output: &Output) -> Result<(), Failed> {
    let files = units(job, None)?;
    std::fs::create_dir_all(directory).map_err(|source| Failed::Written {
        path: directory.to_owned(),
        source,
    })?;
    for (name, text) in files {
        let path = directory.join(name);
        written_whole(&path, &text)?;
        output.note(&format!("{} written", path.display()));
    }
    Ok(())
}

/// A unit's file at `path` replaced whole by `text`, so that systemd reads
/// the old or the new and never a part of either.
pub(crate) fn written_whole(path: &Path, text: &str) -> Result<(), Failed> {
    use std::io::Write as _;
    replace(
        path,
        Attributes::mode(0o644),
        Existing::Replaced,
        |mut file| file.write_all(text.as_bytes()),
    )
    .map_err(|source| Failed::Written {
        path: path.to_owned(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::Path;
    use std::time::Duration;

    use atomos_output::Output;
    use atomos_unit_file::UnitFile;
    use atomos_unit_file::command::word;
    use atomos_unit_file::written::{Unsaid, Unsayable};

    use super::{Measured, Runner, Units, units};
    use crate::schedule::{Asked, JOBS, Job, Misused, Place, Schedule, Work, asked, of};
    use crate::snapshot::Kind;

    /// Every assignment of the unit `text` as systemd reads it -- its
    /// section, its key, its value -- in order; none passed over.
    fn assignments(text: &str) -> Vec<(String, String, String)> {
        let read = UnitFile::read(text).expect("systemd loads it");
        assert!(read.passed_over().is_empty(), "{text}");
        read.sections()
            .iter()
            .flat_map(|section| {
                section.assignments.iter().map(|assignment| {
                    (
                        section.name.clone(),
                        assignment.key.clone(),
                        assignment.value.clone(),
                    )
                })
            })
            .collect()
    }

    /// The triples `said`, owned, as [`assignments`] gives them.
    fn owned(said: &[(&str, &str, &str)]) -> Vec<(String, String, String)> {
        said.iter()
            .map(|(section, key, value)| {
                (
                    (*section).to_owned(),
                    (*key).to_owned(),
                    (*value).to_owned(),
                )
            })
            .collect()
    }

    /// A job named `name`, of no times, whose units are the schedule's,
    /// bounded by the run `measured`: a job past its bound, as a test makes
    /// one.
    fn bounded(name: &'static str, measured: Measured) -> Job {
        Job {
            name,
            title: "A job past its bound",
            does: "nothing in time",
            work: Work::Watch,
            schedule: Schedule::Upon("the test"),
            needs: "nothing",
            place: Place::GateMachines,
            units: Some(Units {
                runner: Runner::Installed,
                measured,
            }),
        }
    }

    /// Verifies: REQ-CI-16. Technique: partition. Oracle: specification.
    ///
    /// The units the schedule writes -- an installed job's service and
    /// timer, its program a path of two words and one that is not UTF-8, a
    /// job of no times, a job whose place installs its own units, the
    /// installed job named no program, a title with a `%` and one no line
    /// carries -- each read back as systemd reads it says the job's
    /// definition.
    #[test]
    fn an_installed_job_s_units_say_its_definition() {
        let job = of(Kind::Advisories);
        let written = units(
            job,
            Some(Path::new("/h/.local/libexec/atomos/atomos-xtask")),
        )
        .expect("sayable");
        let names: Vec<&str> = written.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            names,
            [
                "atomos-advisory-snapshot.service",
                "atomos-advisory-snapshot.timer"
            ]
        );
        let measured = job.units.expect("the schedule's units").measured;
        assert_eq!(
            assignments(&written[0].1),
            owned(&[
                ("Unit", "Description", "atomos CI: Advisory snapshot"),
                ("Unit", "StartLimitIntervalSec", "1h"),
                ("Unit", "StartLimitBurst", "3"),
                ("Service", "Type", "oneshot"),
                (
                    "Service",
                    "Environment",
                    "PATH=%h/.cargo/bin:/usr/local/bin:/usr/bin:/bin"
                ),
                (
                    "Service",
                    "ExecStart",
                    "/h/.local/libexec/atomos/atomos-xtask schedule run advisory-snapshot"
                ),
                (
                    "Service",
                    "TimeoutStartSec",
                    &format!("{}s", measured.deadline().as_secs())
                ),
                ("Service", "MemoryMax", &format!("{}M", measured.ceiling())),
            ])
        );
        assert_eq!(
            assignments(&written[1].1),
            owned(&[
                ("Unit", "Description", "atomos CI: Advisory snapshot"),
                ("Timer", "OnCalendar", "*-*-* 00/6:00:00"),
                ("Timer", "RandomizedDelaySec", "15min"),
                ("Timer", "Persistent", "true"),
                ("Install", "WantedBy", "timers.target"),
            ])
        );
        // A program whose path holds a blank is one word, as systemd
        // unquotes it; one that is not UTF-8 is refused.
        let spaced = units(job, Some(Path::new("/home/a b/atomos-xtask"))).expect("sayable");
        let read = UnitFile::read(&spaced[0].1).expect("systemd loads it");
        let mut line = read.last("Service", "ExecStart").expect("a command");
        let mut words = Vec::new();
        while let Some(said) = word(&mut line).expect("systemd reads it") {
            words.push(said);
        }
        assert_eq!(
            words,
            [
                "/home/a b/atomos-xtask",
                "schedule",
                "run",
                "advisory-snapshot"
            ]
        );
        let unclean = Path::new(std::ffi::OsStr::from_bytes(b"/home/\xff/atomos-xtask"));
        assert!(matches!(
            units(job, Some(unclean)),
            Err(Unsayable { ref section, what: Unsaid::Value { ref name, .. } })
                if section == "Service" && name == "ExecStart"
        ));
        // A job of no times has its service alone; a `%` of a title is no
        // specifier.
        let mut timeless = bounded("timeless", measured);
        timeless.title = "100% of it";
        let written = units(&timeless, Some(Path::new("/p"))).expect("sayable");
        assert_eq!(written.len(), 1);
        assert_eq!(written[0].0, "atomos-timeless.service");
        assert_eq!(
            UnitFile::read(&written[0].1)
                .expect("systemd loads it")
                .last("Unit", "Description"),
            Some("atomos CI: 100%% of it")
        );
        // A job whose place installs its own units has none here; a title
        // no line carries is refused, never written so that systemd reads
        // another.
        assert_eq!(units(JOBS[0], Some(Path::new("/p"))), Ok(Vec::new()));
        // An installed job's units, named no copy of the program they start,
        // are none: they are `install`'s, which lays the copy beside them.
        assert_eq!(units(job, None), Ok(Vec::new()));
        let mut untold = bounded("untold", measured);
        untold.title = "two\nlines";
        assert!(
            units(&untold, Some(Path::new("/p")))
                .is_err_and(|unsayable| unsayable.section == "Unit")
        );
    }

    /// Verifies: REQ-CI-16, REQ-CI-6227. Technique: partition. Oracle: reference.
    ///
    /// The router's upstream watch's service and timer held to the units
    /// written by hand in `ci/jobs/` before the schedule wrote them, their
    /// assignments as systemd read them: each the same, but what the
    /// definition says in their place -- the title, and the bounds of its
    /// measured run where the service held three hours set by hand and no
    /// memory's ceiling.
    #[test]
    fn the_router_s_units_say_what_its_hand_written_units_said_bounded_by_its_measured_run() {
        let job = &crate::schedule::UPSTREAM_WATCH;
        let written = units(job, None).expect("sayable");
        let names: Vec<&str> = written.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            names,
            [
                "atomos-upstream-watch.service",
                "atomos-upstream-watch.timer"
            ]
        );
        let develop = "%h/atomos-develop/atomos";
        assert_eq!(
            assignments(&written[0].1),
            owned(&[
                ("Unit", "Description", "atomos CI: Upstream watch"),
                ("Unit", "StartLimitIntervalSec", "1h"),
                ("Unit", "StartLimitBurst", "3"),
                ("Service", "Type", "oneshot"),
                ("Service", "WorkingDirectory", develop),
                (
                    "Service",
                    "Environment",
                    "PATH=%h/.cargo/bin:/usr/local/bin:/usr/bin:/bin"
                ),
                (
                    "Service",
                    "ExecStartPre",
                    "/usr/bin/git -C %h/atomos-develop/atomos pull --ff-only --quiet \
                     %h/atomos.bundle develop"
                ),
                (
                    "Service",
                    "ExecStart",
                    "%h/.cargo/bin/cargo xtask schedule run upstream-watch"
                ),
                // Ten times 835 s, the router's first run after a build of
                // the task program from nothing; twice 4.5 GiB.
                ("Service", "TimeoutStartSec", "8350s"),
                ("Service", "MemoryMax", "9216M"),
                ("Service", "Nice", "15"),
            ])
        );
        assert_eq!(
            assignments(&written[1].1),
            owned(&[
                ("Unit", "Description", "atomos CI: Upstream watch"),
                ("Timer", "OnCalendar", "*-*-* 00:00:00"),
                ("Timer", "RandomizedDelaySec", "15min"),
                ("Timer", "Persistent", "true"),
                ("Install", "WantedBy", "timers.target"),
            ])
        );
        assert!(job.needs.contains("`~/atomos-develop/atomos`"));
        assert!(job.needs.contains("`~/atomos.bundle`"));
    }

    /// Verifies: REQ-CI-6227. Technique: boundary, exhaustive. Oracle: specification.
    ///
    /// The bounds' rule at its boundaries -- no run, a run whose tenfold is
    /// a whole second and one a moment past it, no memory, the largest run
    /// and memory there are -- and every job whose units the schedule
    /// writes: a job's deadline ten times its longest run
    /// measured, a second at least, its memory's ceiling twice its highest
    /// peak; each written as its unit's `TimeoutStartSec=` and
    /// `MemoryMax=`; a run past its deadline ended before the next start.
    #[test]
    fn every_unit_the_schedule_writes_bounds_its_run_by_its_measured_run() {
        let measured = |time, memory| Measured {
            time,
            memory,
            measurement: "the test",
        };
        let tenth = Duration::from_millis(100);
        assert_eq!(
            measured(Duration::ZERO, 0).deadline(),
            Duration::from_secs(1)
        );
        assert_eq!(measured(tenth, 1).deadline(), Duration::from_secs(1));
        assert_eq!(
            measured(tenth + Duration::from_millis(1), 1).deadline(),
            Duration::from_secs(2)
        );
        assert_eq!(measured(Duration::ZERO, 0).ceiling(), 2);
        assert_eq!(measured(tenth, 196).ceiling(), 392);
        assert_eq!(
            measured(Duration::MAX, u64::MAX).deadline(),
            Duration::from_secs(u64::MAX)
        );
        assert_eq!(measured(Duration::MAX, u64::MAX).ceiling(), u64::MAX);
        let bounded: Vec<&str> = JOBS
            .iter()
            .filter(|job| job.units.is_some())
            .map(|job| job.name)
            .collect();
        assert_eq!(
            bounded,
            [
                "advisory-snapshot",
                "toolchain-snapshot",
                "upstream-watch",
                "jobs-read"
            ]
        );
        for job in &JOBS {
            let Some(bound) = job.units else {
                continue;
            };
            let measured = bound.measured;
            let service = UnitFile::read(&units(job, Some(Path::new("/p"))).expect("sayable")[0].1)
                .expect("systemd loads it");
            let deadline = measured.deadline();
            assert_eq!(
                service.last("Service", "TimeoutStartSec"),
                Some(format!("{}s", deadline.as_secs()).as_str()),
                "{}",
                job.name
            );
            assert_eq!(
                service.last("Service", "MemoryMax"),
                Some(format!("{}M", measured.ceiling()).as_str()),
                "{}",
                job.name
            );
            assert_eq!(deadline, measured.time * super::TIME_MARGIN, "{}", job.name);
            assert_eq!(measured.measurement, "0569");
            // Every job the schedule bounds runs by a period, and its
            // deadline ends a run before the next one starts.
            assert!(
                matches!(
                    job.schedule,
                    Schedule::Every { hours } if deadline < Duration::from_hours(u64::from(hours))
                ),
                "{}",
                job.name
            );
        }
    }

    /// Verifies: REQ-CI-6227. Technique: fault-injection. Oracle: observation.
    ///
    /// Two breakers -- a job whose run outlasts its deadline, and one whose
    /// run outgrows its memory's ceiling -- each run by its unit as the
    /// schedule writes it, by the person's manager, which runs the CI's
    /// units: the first ended at its deadline (`timeout`), the second by
    /// the kernel at its ceiling (`oom-kill`), each failed.
    #[test]
    #[ignore = "an oracle: needs systemctl, and the mechanism stage runs it"]
    fn systemd_ends_a_job_past_its_deadline_or_its_memory_s_ceiling() {
        use atomos_testkit::run::Run;
        use atomos_testkit::timeout::Timeout;
        /// The units laid in the manager's runtime directory, taken away
        /// again however the test ends.
        struct Laid(Vec<(std::path::PathBuf, String)>);
        impl Drop for Laid {
            fn drop(&mut self) {
                for (path, name) in &self.0 {
                    let _ = Run::new("systemctl")
                        .args(["--user", "reset-failed", name.as_str()])
                        .timeout(Timeout::Start)
                        .output();
                    let _ = std::fs::remove_file(path);
                }
            }
        }
        let systemctl = |arguments: &[&str]| {
            Run::new("systemctl")
                .args(["--user"])
                .args(arguments)
                .timeout(Timeout::Start)
                .output()
                .expect("systemctl runs")
        };
        let runtime = std::path::PathBuf::from(
            std::env::var_os("XDG_RUNTIME_DIR").expect("the person's runtime directory"),
        )
        .join("systemd/user");
        std::fs::create_dir_all(&runtime).expect("made");
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let unique = std::process::id();
        let mut laid = Laid(Vec::new());
        for (stand_in, measured, result) in [
            (
                "exec sleep 600",
                Measured {
                    time: Duration::from_millis(100),
                    memory: 64,
                    measurement: "the test",
                },
                "timeout",
            ),
            (
                "exec dd if=/dev/zero of=/dev/null bs=64M count=1",
                Measured {
                    time: Duration::from_secs(6),
                    memory: 1,
                    measurement: "the test",
                },
                "oom-kill",
            ),
        ] {
            let program = scratch.path().join(result);
            atomos_testkit::executable::write(&program, format!("#!/bin/sh\n{stand_in}\n"), 0o755);
            let name: &'static str =
                Box::leak(format!("bounded-{unique}-{result}").into_boxed_str());
            let written = units(&bounded(name, measured), Some(&program)).expect("sayable");
            let (file, text) = &written[0];
            let path = runtime.join(file);
            std::fs::write(&path, text).expect("laid");
            laid.0.push((path, file.clone()));
            let started = systemctl(&["start", file]);
            assert!(!started.status.success(), "{file}: {started:?}");
            let shown = systemctl(&["show", "--property=Result", "--value", file]);
            assert_eq!(
                String::from_utf8_lossy(&shown.stdout).trim(),
                result,
                "{file}: {shown:?}"
            );
        }
    }

    /// Verifies: REQ-CI-16. Technique: scenario, fault-injection. Oracle: specification.
    ///
    /// A job's units laid in a directory for its place, made where it is
    /// not there, with no home; then a directory that cannot be made, a
    /// gate machine's job, whose units `install` lays with the program they
    /// start, a job the schedule writes no units of, words that are no
    /// directory: the files are the units the schedule writes, whole; each
    /// refusal said.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch files, given the modes the case needs"
    )]
    fn a_job_s_units_are_laid_for_its_place_to_install() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (output, _kept) = Output::kept(false);
        let made = directory.path().join("made/units");
        super::laid(&crate::schedule::UPSTREAM_WATCH, &made, &output).expect("laid");
        let written = units(&crate::schedule::UPSTREAM_WATCH, None).expect("sayable");
        assert_eq!(written.len(), 2);
        for (name, text) in written {
            assert_eq!(
                std::fs::read_to_string(made.join(name)).expect("laid"),
                text
            );
        }
        let said = |directory: &Path| {
            atomos_error::said(
                &super::laid(&crate::schedule::UPSTREAM_WATCH, directory, &output)
                    .expect_err("refused"),
            )
        };
        // A directory beneath a file cannot be made.
        let blocked = directory.path().join("blocked");
        std::fs::write(&blocked, "").expect("written");
        let failed = said(&blocked.join("units"));
        assert!(
            failed.starts_with(&format!(
                "{} could not be written: ",
                blocked.join("units").display()
            )),
            "{failed}"
        );
        // A directory no file can be laid in.
        let closed = directory.path().join("closed");
        std::fs::create_dir(&closed).expect("made");
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o500)).expect("closed");
        let failed = said(&closed);
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o755)).expect("opened");
        assert!(
            failed.starts_with(&format!(
                "{} could not be written: ",
                closed.join("atomos-upstream-watch.service").display()
            )),
            "{failed}"
        );
        // The command line that asks for them, read by the driver's tree:
        // what the reader refuses, or what the schedule is asked.
        let read = |line: &str| {
            let words: Vec<std::ffi::OsString> = line
                .split_whitespace()
                .map(std::ffi::OsString::from)
                .collect();
            atomos_arguments::read(
                &crate::task::grammar::PROGRAM,
                &words,
                &atomos_arguments::Environment::default(),
            )
            .map(|asked_for| match asked_for {
                atomos_arguments::Asked::Run(invocation) => {
                    asked(&invocation).expect("read as the tree declares it")
                }
                other => panic!("{line}: {other:?}"),
            })
        };
        assert_eq!(
            read("build units --into /d upstream-watch").expect("read"),
            Ok(Asked::Units(&crate::schedule::UPSTREAM_WATCH, "/d".into()))
        );
        assert_eq!(
            read("build units --into /d advisory-snapshot").expect("read"),
            Err(Misused::Installed("advisory-snapshot"))
        );
        assert_eq!(
            read("build units --into /d fuzzing").expect("read"),
            Err(Misused::NoUnits("fuzzing"))
        );
        assert_eq!(
            read("build units --into /d release-signature").expect("read"),
            Err(Misused::NoUnits("release-signature"))
        );
        assert_eq!(
            Misused::NoUnits("release-signature").to_string(),
            "the schedule writes no units of release-signature: its place installs units of \
             its own, or they are files of ci/jobs/"
        );
        // A flag the command does not take, and a word no job is: the
        // reader's refusals, before the schedule is asked.
        assert!(read("build units --into /d --all upstream-watch").is_err());
        assert!(read("build units --into /d none").is_err());
    }
}
