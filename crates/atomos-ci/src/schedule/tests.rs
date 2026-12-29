// SPDX-License-Identifier: Apache-2.0

//! The tests of the CI's scheduled jobs: each job's definition, its units
//! and its install, read and said. Apart from the schedule's code so that
//! each file stays within CONTRIBUTING.md 5d rule 10's 3,000 lines.

#![cfg(test)]

use std::ffi::OsString;
use std::path::Path;

use atomos_arguments::{Choice, Environment, Refusal, Why};
use atomos_output::Output;

use super::{Asked, JOBS, Job, Misused, Place, Schedule, Work, asked, named, of, table};
use crate::job_units::installed;
use crate::process::Program;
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

/// Verifies: CLI-060 as amended for `cargo xtask` (2026-12-29).
/// Technique: an install with and without what it supersedes, and with
/// no home. Oracle: specification (each act said, none done: no file
/// written or removed, no command run; what the act would fail of
/// before it began fails the rehearsal alike).
#[test]
fn a_rehearsed_install_says_each_act_and_does_none() {
    let home = tempfile::tempdir().expect("a home of the test's own");
    let places = Places {
        home: Some(home.path().to_owned()),
        ..Places::default()
    };
    let libexec = home.path().join(super::LIBEXEC);
    let said = super::rehearsed_install(&places).expect("rehearsed");
    assert!(
        said[0].starts_with("would copy ")
            && said[0].ends_with(&format!(" to {}", libexec.join(super::INSTALLED).display())),
        "{said:?}"
    );
    assert_eq!(
        said.iter()
            .filter(|line| line.starts_with("would write "))
            .count(),
        installed(&libexec, Path::new("/units"))
            .expect("sayable")
            .len()
    );
    assert_eq!(
        said.last(),
        Some(&format!(
            "would run systemctl --user enable --now {}",
            super::timers_of(&installed(&libexec, Path::new("/units")).expect("sayable")).join(" ")
        ))
    );
    assert!(!said.iter().any(|line| line.starts_with("would remove ")));
    assert!(!libexec.exists(), "nothing is written");
    // What an install supersedes is said removed where it is there.
    std::fs::create_dir_all(&libexec).expect("made");
    let superseded = libexec.join(super::SUPERSEDED[0]);
    std::fs::write(&superseded, "").expect("written");
    assert!(
        super::rehearsed_install(&places)
            .expect("rehearsed")
            .contains(&format!("would remove {}", superseded.display()))
    );
    assert!(superseded.exists());
    assert!(matches!(
        super::rehearsed_install(&Places::default()),
        Err(super::Failed::Homeless)
    ));
}

/// Verifies: CLI-060 as amended for `cargo xtask` (2026-12-29).
/// Technique: decision table over the jobs' kinds of work and the
/// places known, and the command line with each spelling of the flag.
/// Oracle: specification (each act said, none done; a job of another
/// place refused as its run is).
#[test]
fn a_rehearsed_job_says_its_act_and_does_none() {
    let home = tempfile::tempdir().expect("a home of the test's own");
    let places = Places {
        home: Some(home.path().to_owned()),
        ..Places::default()
    };
    let run = |job: &Job, given: &Given, places: &Places| {
        super::rehearsed_run(job, given, places).map_err(|failed| atomos_error::said(&failed))
    };
    let dbs = home.path().join(".cargo/advisory-dbs");
    assert_eq!(
        run(&super::ADVISORY_SNAPSHOT, &Given::Recorded, &places),
        Ok(vec![format!(
            "would refresh the advisory snapshot in {}",
            dbs.display()
        )])
    );
    assert_eq!(
        run(
            &super::ADVISORY_SNAPSHOT,
            &Given::Checkout("/c".into()),
            &places
        ),
        Ok(vec![format!(
            "would refresh the advisory snapshot in {}, keeping what the adopted code of /c \
             needs",
            dbs.display()
        )])
    );
    assert!(
        run(
            &super::ADVISORY_SNAPSHOT,
            &Given::Recorded,
            &Places::default()
        )
        .is_err()
    );
    assert!(
        run(
            &super::TOOLCHAIN_SNAPSHOT,
            &Given::Recorded,
            &Places::default()
        )
        .is_err()
    );
    assert_eq!(
        run(&super::FUZZING, &Given::Recorded, &places),
        Ok(vec!["would run cargo xtask test fuzz".to_owned()])
    );
    assert_eq!(
        run(&super::UPSTREAM_WATCH, &Given::Recorded, &places),
        Ok(vec![format!(
            "would run upstream-watch: {}",
            super::UPSTREAM_WATCH.title
        )])
    );
    assert!(run(&super::RELEASE_BUILD, &Given::Recorded, &places).is_err());
    // Through the command line: answered, or failed, and nothing run.
    let (output, kept) = Output::kept(false);
    let driven = |words: &[&str]| {
        crate::task::dispatch(
            ["xtask"].iter().chain(words).map(Into::into).collect(),
            &output,
        )
    };
    assert_eq!(
        driven(&["schedule", "run", "-n", "fuzzing"]),
        std::process::ExitCode::SUCCESS
    );
    assert_eq!(kept.answered(), "would run cargo xtask test fuzz\n");
    assert_eq!(
        driven(&["schedule", "run", "--dry-run", "release-build"]),
        std::process::ExitCode::FAILURE
    );
}

/// What the reader refuses `line` with, at the usage status.
fn refused(line: &str) -> Refusal {
    let error = read(line).map(|_| ()).expect_err(line);
    assert_eq!(error.status, crate::task::USAGE, "{line}");
    error.refusal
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

/// Verifies: REQ-CI-16. Technique: exhaustive over the jobs. Oracle:
/// specification -- each job defined once, found by its name, and the
/// command line's choice of a job is the table's one list, its words
/// each job's name in the table's order.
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
        assert_eq!(named(job.name), Some(*job));
        assert!(JOBS[..index].iter().all(|other| other.name != job.name));
    }
    assert_eq!(named("nothing"), None);
    assert_eq!(
        named("fuzzing").map(super::Job::command).as_deref(),
        Some("cargo xtask schedule run fuzzing")
    );
    let words: Vec<&[&str]> = <&Job as Choice>::NAMES.to_vec();
    let names: Vec<[&str; 1]> = JOBS.iter().map(|job| [job.name]).collect();
    assert_eq!(words, names);
    assert_eq!(<&Job as Choice>::VALUES, JOBS);
    // A machine a place names is named once: what the place says is what
    // the watch holds its job to.
    assert_eq!(Place::ReleaseVm.machine(), Some("atomos-build4"));
    assert_eq!(Place::GuardVm.machine(), Some("atomos-build22"));
    for place in [Place::ReleaseVm, Place::GuardVm] {
        let machine = place.machine().expect("a machine named");
        assert!(place.said().contains(&format!("`{machine}`")), "{place:?}");
    }
    for place in [
        Place::GateMachines,
        Place::RouterVm,
        Place::IdleBuildMachines,
        Place::LandingPool,
    ] {
        assert_eq!(place.machine(), None, "{place:?}");
    }
}

/// Verifies: REQ-CI-16, REQ-CI-6243, REQ-CI-6241. Technique:
/// specification walk of what the install writes and of the table.
/// Oracle: specification -- the gate machines' jobs' units alone, each
/// service running the copy the install lays, its start limited; beside
/// every judged job's service the drop-in that records each run's start
/// and end, of no gate machine's job alone on the router's VM; every job a
/// row of the table; and `systemd.unit(5)`.
#[test]
fn the_units_and_the_table_say_the_definition() {
    use atomos_unit_file::UnitFile;
    let files = installed(Path::new("/l"), Path::new("/u")).expect("sayable");
    let names: Vec<String> = files
        .iter()
        .map(|(path, _)| path.display().to_string())
        .collect();
    let mut expected: Vec<String> = [
        "/u/atomos-advisory-snapshot.service",
        "/u/atomos-advisory-snapshot.timer",
        "/u/atomos-toolchain-snapshot.service",
        "/u/atomos-toolchain-snapshot.timer",
        "/u/atomos-jobs-read.service",
        "/u/atomos-jobs-read.timer",
    ]
    .map(str::to_owned)
    .into();
    // Beside every job's service whose liveness the watch judges -- a
    // job of a period, not the landing pool's --,
    // the drop-in that records each run's end, whoever wrote the service.
    let judged =
        |job: &&&Job| job.schedule.period().is_some() && !matches!(job.place, Place::LandingPool);
    expected.extend(
        JOBS.iter()
            .filter(judged)
            .map(|job| format!("/u/atomos-{}.service.d/ended.conf", job.name)),
    );
    assert_eq!(names, expected);
    assert!(
        files[0]
            .1
            .contains("\nExecStart=/l/atomos-xtask schedule run advisory-snapshot\n")
    );
    // No silent loop: a loop of starts ends, the service failed.
    let service = UnitFile::read(&files[0].1).expect("systemd loads it");
    assert_eq!(service.last("Unit", "StartLimitIntervalSec"), Some("1h"));
    assert_eq!(service.last("Unit", "StartLimitBurst"), Some("3"));
    // On the router's VM the drop-ins alone, of no gate machine's job.
    let router: Vec<String> = crate::job_units::drop_ins(Path::new("/l"), Path::new("/u"), false)
        .expect("sayable")
        .iter()
        .map(|(path, _)| path.display().to_string())
        .collect();
    let beside_its_own: Vec<String> = JOBS
        .iter()
        .filter(judged)
        .filter(|job| job.place != Place::GateMachines)
        .map(|job| format!("/u/atomos-{}.service.d/ended.conf", job.name))
        .collect();
    assert_eq!(router, beside_its_own);
    assert!(router.contains(&"/u/atomos-fuzzing.service.d/ended.conf".to_owned()));
    let ended = &files
        .iter()
        .find(|(path, _)| path.ends_with("atomos-budgets-judged.service.d/ended.conf"))
        .expect("the judged budgets' drop-in")
        .1;
    let ended = UnitFile::read(ended).expect("systemd loads it");
    assert_eq!(
        ended.last("Service", "ExecCondition"),
        Some("-/l/atomos-xtask __schedule began budgets-judged")
    );
    assert_eq!(
        ended.last("Service", "ExecStopPost"),
        Some("-/l/atomos-xtask __schedule ended budgets-judged")
    );
    let table = table();
    assert_eq!(table.lines().count(), 2 + JOBS.len());
    assert!(
        table.contains(
            "| Advisory snapshot | `cargo xtask schedule run advisory-snapshot`: refreshes"
        )
    );
    assert!(table.contains("every 6 hours, and at once after a start that missed one (`OnCalendar=*-*-* 00/6:00:00`, cron `0 */6 * * *`)"));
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
            read(&format!("validate schedule {}", job.name)).expect("read"),
            Err(Misused::NoSnapshot(job.name))
        );
        let failed = super::run_job(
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
            .expect("sayable")
            .iter()
            .all(|(path, _)| !path.to_string_lossy().contains("release"))
    );
    assert_eq!(Schedule::Upon("once").calendar(), None);
    assert_eq!(Schedule::Upon("once").cron(), None);
    assert!(table.contains("| the release VM, `atomos-build4` |"));
    assert!(table.contains(
        "| once the release build of a candidate is there, and again until its answer is laid out |"
    ));
}

/// Verifies: REQ-CI-6, REQ-CI-16, REQ-CI-637, REQ-CI-649, REQ-CI-650,
/// CLI-035. Technique: equivalence partitioning over each command of
/// the noun and `validate schedule`, over `--checkout` and `--release`
/// beside each kind of job -- a job that keeps the advisory snapshot,
/// one that keeps the toolchain's, one that keeps none -- and neither; a
/// release by its whole version and words that are none; a job by a
/// prefix that names one alone, and by one that names two. Oracle:
/// specification -- the grammar of
/// `docs/cli/standard.md` (decision 0285) as the commands' statics
/// declare it, and a refusal at the usage status, 3.
#[test]
fn the_command_line_is_read_as_the_tree_declares_it() {
    let asked = |line: &str| read(line).expect(line);
    assert_eq!(asked("schedule list"), Ok(Asked::List));
    assert_eq!(asked("schedule show"), Ok(Asked::Code));
    assert_eq!(asked("schedule install"), Ok(Asked::Install));
    assert_eq!(asked("schedule install --drop-ins"), Ok(Asked::DropIns));
    // The commands of the jobs' liveness: a run's start and end of a job,
    // and the reading run as a job.
    assert_eq!(
        asked("__schedule ended budgets-judged"),
        Ok(Asked::Ended(&super::BUDGETS_JUDGED))
    );
    assert_eq!(
        asked("__schedule began mutation"),
        Ok(Asked::Began(&super::MUTATION))
    );
    assert_eq!(
        asked("schedule run jobs-read"),
        Ok(Asked::Run(&super::JOBS_READ, Given::Recorded))
    );
    assert_eq!(
        asked("build units --into /tmp/units upstream-watch"),
        Ok(Asked::Units(&super::UPSTREAM_WATCH, "/tmp/units".into()))
    );
    assert_eq!(
        asked("schedule install --into /tmp/laid --home /var/lib/atomos/advisories"),
        Ok(Asked::Lay {
            into: "/tmp/laid".into(),
            home: "/var/lib/atomos/advisories".into()
        })
    );
    assert_eq!(
        asked("schedule run fuzzing"),
        Ok(Asked::Run(&super::FUZZING, Given::Recorded))
    );
    // A prefix that names one job alone names it (gnulib's argmatch).
    assert_eq!(
        asked("schedule run upstream"),
        Ok(Asked::Run(&super::UPSTREAM_WATCH, Given::Recorded))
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
        asked("validate schedule toolchain-snapshot"),
        Ok(Asked::Check(Kind::Toolchain))
    );
    // A release's installed toolchain held to its record: the
    // toolchain snapshot's alone, and a release by its whole version.
    assert_eq!(
        asked("validate schedule --release 1.101.0 toolchain-snapshot"),
        Ok(Asked::Compared("1.101.0".to_owned()))
    );
    assert_eq!(
        asked("validate schedule toolchain-snapshot --release=1.101.0"),
        Ok(Asked::Compared("1.101.0".to_owned()))
    );
    for (line, word) in [
        (
            "validate schedule --release stable toolchain-snapshot",
            "stable",
        ),
        ("validate schedule --release . toolchain-snapshot", "."),
    ] {
        assert_eq!(
            asked(line),
            Err(Misused::NoRelease(word.to_owned())),
            "{line}"
        );
    }
    assert_eq!(
        asked("validate schedule advisory-snapshot"),
        Ok(Asked::Check(Kind::Advisories))
    );
    assert_eq!(
        asked("validate schedule --checkout ../tree advisory-snapshot"),
        Ok(Asked::CheckAdopted("../tree".into()))
    );
    assert_eq!(
        asked("validate schedule --checkout /srv/checkout"),
        Ok(Asked::CodeOf("/srv/checkout".into()))
    );
}

/// Verifies: REQ-CI-6, CLI-020. Technique: equivalence partitioning of
/// what the tree takes and the command does not -- a checkout beside a
/// job that keeps none, a release beside a job that is not the
/// toolchain's, no job. Oracle: specification -- each said at the usage
/// status by the command.
#[test]
fn what_the_tree_takes_and_the_command_does_not_is_said_as_a_misuse() {
    let asked = |line: &str| read(line).expect(line);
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
            "validate schedule --checkout . toolchain-snapshot",
            Misused::Checkout("toolchain-snapshot"),
        ),
        (
            "validate schedule mutation",
            Misused::NoSnapshot("mutation"),
        ),
        (
            "validate schedule --checkout . release-build",
            Misused::NoSnapshot("release-build"),
        ),
        (
            "validate schedule --release 1.101.0 upstream-watch",
            Misused::NoSnapshot("upstream-watch"),
        ),
        (
            "validate schedule jobs-read",
            Misused::NoSnapshot("jobs-read"),
        ),
        (
            "validate schedule --release 1.101.0 advisory-snapshot",
            Misused::Release,
        ),
        (
            "validate schedule --release 1.101.0 --checkout . toolchain-snapshot",
            Misused::Release,
        ),
        ("validate schedule --release 1.101.0", Misused::Release),
        (
            "validate schedule --release 1.101.0 --checkout .",
            Misused::Release,
        ),
        ("validate schedule", Misused::Unnamed),
        (
            "schedule install --into laid --home /home",
            Misused::Relative,
        ),
        (
            "build units --into units fuzzing",
            Misused::NoUnits("fuzzing"),
        ),
        (
            "build units --into units advisory-snapshot",
            Misused::Installed("advisory-snapshot"),
        ),
        (
            "schedule install --into /laid --home home",
            Misused::Relative,
        ),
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
        refused("validate schedule fuzzing mutation"),
        Refusal::ExtraOperand("mutation".into())
    );
    assert_eq!(
        refused("schedule show crates"),
        Refusal::ExtraOperand("crates".into())
    );
    assert!(matches!(
        refused("validate schedule --checkout"),
        Refusal::Scan(_)
    ));
    assert!(matches!(
        refused("validate schedule toolchain-snapshot --release"),
        Refusal::Scan(_)
    ));
    assert!(matches!(
        refused("schedule run --release 1.101.0 toolchain-snapshot"),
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
    // A job's units are written into a directory it names.
    assert_eq!(
        refused("build units upstream-watch"),
        Refusal::Missing(vec!["--into".to_owned()])
    );
    // What the install lays for another account names both places.
    assert_eq!(
        refused("schedule install --into /laid"),
        Refusal::Requires("--into".to_owned(), "--home".to_owned())
    );
    // A run's start and end are of a job named.
    assert_eq!(refused("__schedule ended"), Refusal::MissingOperand("JOB"));
    assert!(matches!(
        refused("__schedule began nothing"),
        Refusal::InvalidArgument { of, .. } if of == "JOB"
    ));
    // The drop-ins alone are laid for this machine, never for another
    // account.
    assert_eq!(
        refused("schedule install --drop-ins --into /laid --home /home"),
        Refusal::Conflict("--drop-ins".to_owned(), "--into".to_owned())
    );
    assert_eq!(refused("schedule"), Refusal::MissingCommand);
    for former in ["check", "code", "verify", "again"] {
        assert!(
            matches!(
                refused(&format!("schedule {former} fuzzing")),
                Refusal::UnknownCommand { word, .. } if word == former
            ),
            "{former}"
        );
    }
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
        read(&format!("schedule run {}", job.name)).expect("read"),
        Ok(Asked::Run(job, Given::Recorded))
    );
    assert_eq!(
        read(&format!("validate schedule {}", job.name)).expect("read"),
        Err(Misused::NoSnapshot(job.name))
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
    // Its units the release VM's own; the drop-in beside its service the
    // install's.
    assert!(
        installed(Path::new("/l"), Path::new("/u"))
            .expect("sayable")
            .iter()
            .all(|(path, _)| !path.to_string_lossy().contains(job.name)
                || path.ends_with(format!("atomos-{}.service.d/ended.conf", job.name)))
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
    let here = super::run_job(job, &Given::Recorded, &Places::default(), &output);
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
    std::fs::remove_file(checkout.join("crates/atomos-intake/src/version.rs")).expect("removed");
    assert_eq!(
        super::diverging(checkout),
        [
            "crates/atomos-ci/src/adopted.rs".to_owned(),
            "crates/atomos-intake/src/version.rs (No such file or directory (os error 2))"
                .to_owned()
        ]
    );
    let (output, _kept) = Output::kept(false);
    let said = atomos_error::said(&super::built_from(checkout, &output).expect_err("another"));
    assert_eq!(
        said,
        format!(
            "this program is not built from the schedule's code {} holds: \
             crates/atomos-ci/src/adopted.rs, crates/atomos-intake/src/version.rs (No such file \
             or directory (os error 2)) differ; install it from there with cargo xtask \
             schedule install",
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
    let mode = |path: &Path| std::fs::metadata(path).expect("there").permissions().mode() & 0o7777;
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
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test closes and opens the places it just made"
        )]
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("set");
    };
    let failed = |libexec: &Path| atomos_error::said(&super::record(libexec).expect_err("refused"));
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
/// module beside one: beneath `crates/`, named, so that a change to one
/// tests what reads it.
fn in_this_workspace(path: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../crates")
        .join(path.strip_prefix("crates/").expect("in crates/"))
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
    static DIRECTORIES: std::sync::OnceLock<Vec<std::path::PathBuf>> = std::sync::OnceLock::new();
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

/// The crates beneath every program of the driver: the schedule's code
/// may reach each as not its own.
const LEAVES: [&str; 18] = [
    // The one reader of the account databases, which the host's
    // tools read the person's subordinate ids by: a leaf beneath
    // the driver, as the package database's reader is.
    "crates/atomos-accounts/",
    "crates/atomos-arguments/",
    // How a client judges a server's chain (`tls::revocation::Checked`),
    // which every fetch's client is made with: beneath the one HTTPS
    // client.
    "crates/atomos-cryptography/",
    "crates/atomos-debian/",
    "crates/atomos-directories/",
    "crates/atomos-elf/",
    "crates/atomos-error/",
    // The one codec of hexadecimal (decision 0053), which the
    // rule's reader of a record's digests reaches: a leaf beneath
    // the driver.
    "crates/atomos-hexadecimal/",
    "crates/atomos-http-agent/",
    "crates/atomos-https/",
    "crates/atomos-json/",
    "crates/atomos-output/",
    // The machine's revocation source, which the driver makes once a run
    // for every fetch's client and links no journal (D-20270102-1014).
    "crates/atomos-revocation-reader/",
    "crates/atomos-syscall-process/",
    // The content digest of a tree, which the rule's half of the
    // register's file reaches -- a record's lines held to the bytes
    // they name -- and the register's reading never does: a leaf
    // beneath the driver.
    "crates/atomos-tree-digest/",
    "crates/atomos-tsv/",
    // The one writer of systemd's unit files, which renders the
    // units the schedule's code declares in their one form.
    "crates/atomos-unit-file/",
    "crates/atomos-uri/",
];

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
        "crates/atomos-ci/src/fetch",
        "crates/atomos-ci/src/task",
        // The tree of `cargo xtask`, which the driver's commands are
        // declared in and read by: moved out of `task` into a crate of its
        // own (decision 0200, amended 2026-12-31), shared as `task` is.
        "crates/atomos-task-grammar/",
        "crates/atomos-ci/src/model",
        "crates/atomos-ci/src/toolchain",
        "crates/atomos-ci/src/json",
        "crates/atomos-ci/src/repository",
        // The CI's one today (the verdicts' `today`), which the looks
        // of the register are counted from.
        "crates/atomos-ci/src/verdict",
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
        // The flakes stage's places and their kinds, which the host's
        // tools look for (flakes-file-systems), read as the memory row is.
        "crates/atomos-ci/src/flakes/conditions",
        "crates/atomos-ci/src/flakes/places",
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
        // The driver's one SHA-256, naming a reading's schedule code.
        "crates/atomos-ci/src/digest",
        // The continuous jobs' own records of results, read by the readers
        // of the jobs that write them, and their judging: a record another
        // line's reader cannot read makes no reading, said unread, and its
        // judging is the watch's, a program built from the checkout it
        // judges (`atomos-watch`).
        "crates/atomos-ci/src/continuous/results",
        "crates/atomos-ci/src/liveness/results",
        // The one way a text another wrote is shown, by which the record
        // of a run's end quotes the line the run said: a leaf beneath
        // `atomos-output`.
        "crates/atomos-terminal-text/",
    ];
    let named = |file: &str| {
        own.contains(&file)
            || LEAVES.iter().any(|leaf| file.starts_with(leaf))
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
    // The register's reader, the pin's and the tools list's are reached,
    // and compared.
    for file in [
        "crates/atomos-conformance/src/origin/mod.rs",
        "crates/atomos-cargo-workspace/src/origin.rs",
        "crates/atomos-cargo-workspace/src/document.rs",
        "crates/atomos-conformance/src/origin/sums.rs",
        "crates/atomos-toolchain-file/src/lib.rs",
        "crates/atomos-cargo/src/configuration.rs",
        "crates/atomos-cargo/src/lock.rs",
        "crates/atomos-ci/src/snapshot/index.rs",
        "crates/atomos-conformance/src/tools.rs",
    ] {
        assert!(
            reached.contains(file) && own.contains(&file),
            "{file}: {reached:?}"
        );
    }
    // Every file it names exists in this workspace.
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
    assert!(matches!(
        read(&format!("schedule run {}", job.name)),
        Ok(Ok(Asked::Run(run, Given::Recorded))) if run == job
    ));
    assert_eq!(
        read(&format!("validate schedule {}", job.name)).expect("read"),
        Ok(Asked::CheckGuard),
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
    // What it names of a pack's blocks: the first forty, as the engine
    // writes them down, the others counted.
    assert!(
        job.does.contains(
            "for every table or block made otherwise for one test -- of a pack's blocks its \
             first forty, the others counted --"
        ),
        "{}",
        job.does
    );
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
    use crate::steps::{ALIKE, DIFFERENCES, RAN, RECORDS_COMPARED, Unrepeatable};
    let compared = |ran: &[&str], alike: &[&str], differences: &[&str]| {
        let directory = tempfile::tempdir().expect("a directory");
        for (folder, names) in [(RAN, ran), (ALIKE, alike), (DIFFERENCES, differences)] {
            std::fs::create_dir_all(directory.path().join(folder)).expect("a folder");
            for name in names {
                std::fs::write(directory.path().join(folder).join(name), "differs\n")
                    .expect("noted");
            }
        }
        // A table and a pack of blocks made again, alike to the first.
        let tallies = directory.path().join(RECORDS_COMPARED);
        std::fs::create_dir_all(&tallies).expect("a folder");
        for name in ["table.aa.1", "block.0.1"] {
            std::fs::write(tallies.join(name), "1\t1\t0\t0\n").expect("tallied");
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
        super::run_job(
            job,
            &Given::Recorded,
            &Places::default(),
            &Output::kept(false).0
        ),
        Err(super::Failed::Homeless)
    ));
    assert!(matches!(
        read(&format!("schedule run {}", job.name)),
        Ok(Ok(Asked::Run(run, Given::Recorded))) if run == job
    ));
    assert!(matches!(
        read(&format!("validate schedule {}", job.name)),
        Ok(Err(Misused::NoSnapshot(name))) if name == job.name
    ));
    assert_eq!(job.place, Place::RouterVm);
    assert!(table().contains(
        "| Upstream watch | `cargo xtask schedule run upstream-watch`: reads every upstream"
    ));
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
}

/// Verifies: decision 0412 point 3 (an item said read, `component
/// confirm`). Technique: scenario -- no home, the watch's program
/// failing, then saying the item read; the command line missing a part
/// of the item. Oracle: specification -- the watch's program asked with
/// its command, the home and the item, its status the command's; the
/// tree refuses an item not named whole.
#[test]
fn an_item_said_read_is_the_watch_s_own_command() {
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
    ending(1);
    let home = root.join("home");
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
    // Through the tree: each of the item's three named, or refused.
    let (output, _kept) = Output::kept(false);
    let driven = |words: &[&str]| {
        crate::task::dispatch(
            ["xtask"].iter().chain(words).map(Into::into).collect(),
            &output,
        )
    };
    assert_eq!(
        driven(&[
            "component",
            "confirm",
            "--directory",
            "Cargo.lock",
            "--upstream",
            "syn"
        ]),
        std::process::ExitCode::from(crate::task::USAGE)
    );
}

/// Verifies: REQ-CI-19. Technique: fault-injection. Oracle: specification.
///
/// An install whose units systemd could not read as written -- the
/// person's home not UTF-8, the copy's path in their `ExecStart=` -- is
/// refused before anything is laid: no copy of the program, no record,
/// no unit.
#[test]
fn an_install_whose_units_cannot_be_written_lays_nothing() {
    use std::os::unix::ffi::OsStrExt as _;
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let home = directory
        .path()
        .join(std::ffi::OsStr::from_bytes(b"home-\xff"));
    let places = Places {
        home: Some(home.clone()),
        ..Places::default()
    };
    let (output, _kept) = Output::kept(false);
    assert!(matches!(
        super::install(&places, &output),
        Err(super::Failed::Unsayable(_))
    ));
    assert!(!home.exists(), "nothing is laid");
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
        "# kind: data\n# columns:\tkind\tname\tversion\tstages\tused by\t[owner:]\t[spellings:]\t[through:]\t[unreached:]\twhy\n\
         toolchain\trust\t-\tall\tci/host-setup.sh\tthe pin\n",
    )
    .expect("written");
    std::fs::write(
        root.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.101.0\"\n",
    )
    .expect("written");
    let components = root.join("rustup/toolchains/1.101.0-x86_64-unknown-linux-gnu/lib/rustlib");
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
        format!("test fuzz under 1.101.0 0 in {}\n", root.display())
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
        "cargo xtask test coverage ended with status 3"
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
