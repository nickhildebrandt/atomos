// SPDX-License-Identifier: Apache-2.0

//! The tests of the admission: apart from it so that each file stays
//! within CONTRIBUTING.md 5d rule 10's 3,000 lines.

#![cfg(test)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsString;
use std::io::Read as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_output::Output;

use super::broker::{Broker, Event};
use super::ledger::{Beside, Ledger};
use super::need::Need;
use super::{
    CONFIGURATION, Error, LIBRARY_PATH, MEASUREMENT, ORACLES, PLACED, Run, Runner, Starts, TIER,
    Test, UNSTARTED, Unplaced, fits_free, linked, placed, placed_names, processes, run, test,
    within,
};

/// The files of a kernel of `directory`'s own.
fn kernel_in(directory: &Path) -> crate::machine::Kernel {
    crate::machine::Kernel {
        meminfo: directory.join("meminfo"),
        cgroup: directory.join("cgroup"),
        groups: directory.join("groups"),
        hostname: directory.join("hostname"),
        processes: directory.join("processes"),
        zoneinfo: directory.join("zoneinfo"),
        settings: directory.join("settings"),
    }
}

/// A host of `directory`'s own with room for guests of `mebibytes`,
/// whose kernel says all of them are free, the process in no bounded
/// group: beside them the build's working set alone, its kernel holding
/// nothing, keeping nothing free and letting no data wait.
fn host_with(directory: &Path, mebibytes: u64) -> super::room::Host {
    let kernel = kernel_in(directory);
    meminfo_said(&kernel, mebibytes, mebibytes);
    std::fs::write(
        &kernel.zoneinfo,
        "Node 0, zone   Normal\n        high     0\n        managed  1\n        \
         protection: (0)\n",
    )
    .expect("written");
    std::fs::create_dir_all(&kernel.settings).expect("made");
    std::fs::write(kernel.settings.join("dirty_bytes"), "0\n").expect("written");
    std::fs::write(kernel.settings.join("dirty_ratio"), "0\n").expect("written");
    std::fs::write(&kernel.cgroup, "0::/run.scope\n").expect("written");
    // The machine's root, which hands its groups the memory controller,
    // and the process's group, unbounded, the kernel having killed none
    // of its processes.
    let group = kernel.groups.join("run.scope");
    std::fs::create_dir_all(&group).expect("made");
    std::fs::write(
        kernel.groups.join("cgroup.controllers"),
        "cpu memory pids\n",
    )
    .expect("written");
    std::fs::write(group.join("cgroup.controllers"), "cpu memory pids\n").expect("written");
    std::fs::write(group.join("memory.max"), "max\n").expect("written");
    std::fs::write(
        group.join("memory.events"),
        "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\noom_group_kill 0\n",
    )
    .expect("written");
    super::room::Host::of(&kernel).expect("this process's group read")
}

/// `kernel`'s `/proc/meminfo`: room for guests of `room` mebibytes beside
/// the build's working set, `free` of them free, its kernel holding
/// nothing.
fn meminfo_said(kernel: &crate::machine::Kernel, room: u64, free: u64) {
    let total = (room + super::room::WORKING_SET) * 1024;
    std::fs::write(
        &kernel.meminfo,
        format!(
            "MemTotal: {total} kB\nMemFree: {total} kB\nMemAvailable: {} kB\nBuffers: 0 kB\n\
             Cached: 0 kB\nSwapCached: 0 kB\nAnonPages: 0 kB\n",
            free * 1024
        ),
    )
    .expect("written");
}

/// A run of `binary` in `directory`, three at a time in 4 GiB, laid in
/// `scope` where one is given, born there by `driver`.
fn asked(directory: &Path, binary: &Path, scope: Option<&Path>, driver: &Path) -> Run {
    Run {
        jobs: 3,
        host: host_with(directory, 4096),
        scope: scope.map(Path::to_owned),
        driver: driver.to_owned(),
        directory: directory.to_owned(),
        starts: Starts::Tests {
            binary: binary.to_owned(),
            ignored: false,
        },
        results: directory.to_owned(),
        kept_free: None,
        sockets: None,
        placed: Vec::new(),
        told: super::Told::new(),
    }
}

fn named(name: &str) -> Test {
    Test {
        name: name.to_owned(),
        deadline: atomos_testkit::timeout::Timeout::Start.duration(),
    }
}

/// A driver in `here` that bears a test in its groups, as `cargo xtask
/// __control-groups enter` does, writing `<test>.born` where it does.
fn driver_in(here: &Path) -> PathBuf {
    let driver = here.join("driver");
    atomos_testkit::executable::write(
        &driver,
        "#!/bin/sh\n[ \"$1 $2\" = '__control-groups enter' ] || exit 9\n\
         printf '%s\\n' \"$4\" >\"$4.born\"\nshift 4\nexec \"$@\"\n",
        0o755,
    );
    driver
}

/// `test`'s two groups under `scope`, empty and holding nothing, the
/// kernel having killed `killed` of its processes in the first.
fn emptied(scope: &Path, test: &str, killed: u64) {
    for (group, killed) in [("tests", killed), ("builds", 0)] {
        let at = scope.join(group).join(test);
        std::fs::create_dir_all(&at).expect("made");
        std::fs::write(at.join("memory.current"), "0\n").expect("written");
        std::fs::write(
            at.join("memory.stat"),
            "anon 0\nfile 0\nshmem 0\ninactive_file 0\nactive_file 0\nslab_reclaimable 0\n",
        )
        .expect("written");
        std::fs::write(
            at.join("memory.events"),
            format!("low 0\nhigh 0\nmax 0\noom {killed}\noom_kill {killed}\noom_group_kill 0\n"),
        )
        .expect("written");
        std::fs::write(at.join("cgroup.events"), "populated 0\nfrozen 0\n").expect("written");
        // The files the kernel gives every group, which ending it writes.
        std::fs::write(at.join("cgroup.kill"), "").expect("written");
        std::fs::write(at.join("cgroup.procs"), "").expect("written");
    }
}

/// Verifies: REQ-CI-490. Technique: partition. Oracle: specification:
/// a deadline in whole seconds, a tab, a name.
#[test]
fn a_test_is_its_deadline_and_its_name() {
    assert_eq!(
        test("60\tmodule::a_test"),
        Some(Test {
            name: "module::a_test".to_owned(),
            deadline: Duration::from_secs(60),
        })
    );
    for unread in ["60", "sixty\ta", "60\t", "-1\ta"] {
        assert_eq!(test(unread), None, "{unread:?}");
    }
}

/// Verifies: REQ-CI-6174. Technique: boundary values of the host's free
/// memory around a test's estimate, what is kept and what the running
/// tests have not yet touched; none running. Oracle: specification: a
/// test fits where all of them together are within what the host has
/// free, and one always runs.
#[test]
fn a_test_fits_where_the_host_has_free_its_estimate_beside_the_kept_and_the_untouched() {
    assert!(fits_free(200, 700, 100, 400, 2), "700 of 700");
    assert!(!fits_free(200, 699, 100, 400, 2), "700 of 699");
    assert!(!fits_free(200, 0, 0, 0, 1), "nothing free");
    assert!(fits_free(200, 0, 100, 0, 0), "none runs: one always does");
    assert!(!fits_free(u64::MAX, u64::MAX - 1, 1, 1, 1), "no sum wraps");
}

/// The scratch run of `count` programs in `here`, each a script that
/// says its arguments, `jobs` at a time at most, on a host whose
/// kernel says it has room for `room` mebibytes and `free` of them free
/// ([`meminfo_said`]), the run admitting by the free memory beside `kept`
/// where that is given.
fn programs_in(here: &Path, jobs: usize, (room, free): (u64, u64), kept: Option<u64>) -> Run {
    let program = here.join("program");
    atomos_testkit::executable::write(&program, "#!/bin/sh\necho \"$@\"\n", 0o755);
    let mut run_of = asked(here, &program, None, &program);
    let kernel = kernel_in(here);
    meminfo_said(&kernel, room, free);
    run_of.host = super::room::Host::of(&kernel).expect("this process's group read");
    run_of.jobs = jobs;
    run_of.kept_free = kept;
    run_of.starts = Starts::Programs {
        program,
        arguments: [(
            "a".to_owned(),
            vec![OsString::from("-x"), OsString::from("1")],
        )]
        .into_iter()
        .collect(),
        kept: OsString::from("fuzzing"),
    };
    run_of
}

/// Verifies: REQ-CI-6174. Technique: decision table over the bounds --
/// the processors (the run's jobs), the host's free memory beside what
/// is kept, both, neither -- with six programs of 200 MiB each.
/// Oracle: specification: never more at once than the jobs, nor than
/// the free memory less what is kept holds at the estimates -- 4 of
/// 1,000 MiB free beside 100 kept -- and every program runs to its end;
/// the breaker, the free memory's bound left out, runs all six at once
/// in the same host's room, so that the bound is what holds the run to
/// four.
#[test]
fn programs_run_at_once_no_more_than_the_processors_and_the_free_memory_hold() {
    for (jobs, kept, most) in [
        (2, Some(100), 2),
        (10, Some(100), 4),
        (3, Some(100), 3),
        (10, None, 6),
    ] {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let here = directory.path();
        let run_of = programs_in(here, jobs, (100_000, 1_000), kept);
        let names = ["a", "b", "c", "d", "e", "f"];
        let ran = run(
            &run_of,
            names.iter().map(|name| named(name)).collect(),
            |_| Need::Measured(200),
            &Output::kept(false).0,
        )
        .expect("ran");
        assert_eq!(ran, most, "{jobs} jobs, {kept:?} kept");
        for name in names {
            assert!(
                std::fs::read_to_string(here.join(format!("{name}.done")))
                    .expect("its end written")
                    .starts_with("0 "),
                "{name}"
            );
        }
        assert_eq!(
            std::fs::read_to_string(here.join("a.log")).expect("said"),
            "-x 1\n",
            "its own arguments"
        );
        assert_eq!(
            std::fs::read_to_string(here.join("b.log")).expect("said"),
            "\n",
            "none named for it"
        );
    }
}

/// Verifies: REQ-CI-6174. Technique: decision table over what the
/// running programs' groups hold of their estimates (nothing, half,
/// all), six programs of 300 MiB laid in a scope, ten at a time, on a
/// host whose kernel says 1,000 MiB are free beside 100 kept. Oracle:
/// specification: a running program counts against the free memory
/// only with what it was admitted at and has not yet touched, which the
/// kernel does not yet count as used -- three at once where the groups
/// hold nothing, five where they hold half, all six where they hold the
/// whole; counting the whole estimate of each, as the free memory
/// already shows what they hold, admits three every time.
#[test]
fn running_programs_count_against_the_free_memory_only_with_what_they_have_not_touched() {
    for (held, most) in [(0_u64, 3), (150, 5), (300, 6)] {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let here = directory.path();
        let scope = here.join("scope");
        let mut run_of = programs_in(here, 10, (100_000, 1_000), Some(100));
        run_of.scope = Some(scope.clone());
        run_of.driver = driver_in(here);
        let names = ["a", "b", "c", "d", "e", "f"];
        for name in names {
            emptied(&scope, name, 0);
            std::fs::write(
                scope.join("tests").join(name).join("memory.current"),
                format!("{}\n", held << 20),
            )
            .expect("written");
        }
        let ran = run(
            &run_of,
            names.iter().map(|name| named(name)).collect(),
            |_| Need::Measured(300),
            &Output::kept(false).0,
        )
        .expect("ran");
        assert_eq!(ran, most, "{held} MiB held of each");
        for name in names {
            assert!(
                std::fs::read_to_string(here.join(format!("{name}.done")))
                    .expect("its end written")
                    .starts_with("0 "),
                "{name}"
            );
        }
    }
}

/// Verifies: REQ-CI-6174. Technique: partition of where a program's
/// processor time is read (its groups' `cpu.stat`; groups without
/// one, where the driver reaped it). Oracle: specification: the end written
/// names the seconds of the processor its groups' processes spent where
/// they say it, else what the driver reaped of it, a count either way.
#[test]
fn a_program_s_end_names_the_processor_time_it_spent() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let here = directory.path();
    let scope = here.join("scope");
    let mut run_of = programs_in(here, 2, (100_000, 50_000), None);
    run_of.scope = Some(scope.clone());
    run_of.driver = driver_in(here);
    for name in ["counted", "uncounted"] {
        emptied(&scope, name, 0);
    }
    for (group, usec) in [("tests", 2_500_000), ("builds", 500_000)] {
        std::fs::write(
            scope.join(group).join("counted/cpu.stat"),
            format!("usage_usec {usec}\nuser_usec {usec}\nsystem_usec 0\n"),
        )
        .expect("written");
    }
    run(
        &run_of,
        vec![named("counted"), named("uncounted")],
        |_| Need::Measured(1),
        &Output::kept(false).0,
    )
    .expect("ran");
    let spent = |name: &str| {
        std::fs::read_to_string(here.join(format!("{name}.done")))
            .expect("its end written")
            .split_whitespace()
            .nth(4)
            .map(str::to_owned)
    };
    assert_eq!(spent("counted").as_deref(), Some("3.000"));
    let reaped = spent("uncounted").expect("a fifth word");
    assert!(reaped.parse::<f64>().is_ok(), "{reaped}");
}

/// Verifies: REQ-CI-6174. Technique: fault injection (the host's
/// memory unread at the second pass, once the first program it admitted
/// has made it so). Oracle: specification: what the host has free is
/// read again before the next program starts, and a run that cannot
/// read it starts no more, saying why.
#[test]
fn a_run_that_admits_by_the_free_memory_and_cannot_read_it_again_starts_no_more() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let here = directory.path();
    let run_of = programs_in(here, 1, (1_000, 1_000), Some(100));
    atomos_testkit::executable::write(
        here.join("program"),
        format!(
            "#!/bin/sh\nprintf 'MemTotal: 1024000 kB\\n' >'{}'\n",
            here.join("meminfo").display()
        ),
        0o755,
    );
    let error = run(
        &run_of,
        vec![named("a"), named("b")],
        |_| Need::Measured(1),
        &Output::kept(false).0,
    )
    .expect_err("unread");
    assert!(
        matches!(error, Error::Room(_)),
        "{}",
        atomos_error::said(&error)
    );
    assert!(here.join("a.done").exists(), "the first ran");
    assert!(!here.join("b.log").exists(), "the second never started");
}

/// Verifies: REQ-CI-6174. Technique: scenario (a failed program of a
/// run of programs, the records named). Oracle: specification: a
/// failed program's record is kept under the name the run gives, not
/// its program's.
#[test]
fn a_failed_program_s_record_is_kept_under_the_run_s_name() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let here = directory.path();
    let records = here.join("records");
    let mut run_of = programs_in(here, 2, (1_000, 1_000), None);
    atomos_testkit::executable::write(
        here.join("program"),
        "#!/bin/sh\necho failed\nexit 3\n",
        0o755,
    );
    run_of.placed = vec![(
        crate::run::RECORDS_VARIABLE,
        records.clone().into_os_string(),
    )];
    run(
        &run_of,
        vec![named("a")],
        |_| Need::Measured(1),
        &Output::kept(false).0,
    )
    .expect("ran");
    assert_eq!(
        std::fs::read_to_string(records.join("fuzzing/a/output.log")).expect("kept"),
        "failed\n"
    );
}

/// Verifies: REQ-CI-490, REQ-CI-570. Technique: equivalence classes
/// of each variable (a value, empty, unset), every other variable of
/// the project's own set beside them. Oracle: specification: what the
/// stage and the driver placed for the tests is each variable of
/// `PLACED` that names anything, in its order, and nothing else; the
/// records are where the driver names them, and nowhere where it names
/// none.
#[test]
fn what_is_placed_for_the_tests_is_each_variable_that_names_anything() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let here = directory.path();
    // A directory no configuration of cargo's is above: what is placed
    // alone.
    let placed = |variable: &dyn Fn(&str) -> Option<OsString>| {
        placed(here, &[], variable).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    assert_eq!(PLACED[1], atomos_testkit::evidence::RECORDS);
    assert_eq!(PLACED[2], atomos_testkit::driver_run::VARIABLE);
    assert_eq!(MEASUREMENT, atomos_testkit::measured::VARIABLE);
    let environment = |empty: &'static str, unset: &'static str| {
        move |name: &str| match name {
            _ if name == unset => None,
            _ if name == empty => Some(OsString::new()),
            _ => Some(OsString::from(format!("/placed/{name}"))),
        }
    };
    let every: Vec<_> = PLACED
        .into_iter()
        .map(|name| (name, OsString::from(format!("/placed/{name}"))))
        .collect();
    assert_eq!(placed(&environment("", "")), every);
    for left in PLACED {
        let without: Vec<_> = every
            .iter()
            .filter(|(name, _)| *name != left)
            .cloned()
            .collect();
        assert_eq!(placed(&environment(left, "")), without, "{left} empty");
        assert_eq!(placed(&environment("", left)), without, "{left} unset");
    }
    let records = |placed| Run {
        placed,
        ..asked(here, &here.join("t"), None, &here.join("d"))
    };
    assert_eq!(
        records(every.clone()).records(),
        Some(Path::new("/placed/ATOMOS_CI_RECORDS"))
    );
    let unnamed = placed(&environment(crate::run::RECORDS_VARIABLE, ""));
    assert_eq!(records(unnamed).records(), None, "an empty path names none");
    assert_eq!(placed(&|_: &str| None), Vec::new(), "none set");
}

/// Verifies: REQ-CI-6121. Technique: partition -- the workspace's own
/// configuration of cargo's, found from the workspace and from a
/// crate's directory beneath it, with the caller's variables and
/// without; none; one that does not read; one that cannot be read.
/// Oracle: specification, cargo's `[env]` -- after what is placed, the
/// sysroot beneath the workspace in every case, as no program the
/// driver starts is handed the caller's; the C compiler's flags where
/// the caller sets none; nothing of cargo's without the file; and a
/// file that does not read refused by its path and line.
#[test]
fn a_test_is_handed_what_cargo_s_configuration_gives_it_after_what_is_placed() {
    let root = tempfile::tempdir().expect("a directory of the test's own");
    let none = |_: &str| None;
    let tier = |name: &str| (name == TIER).then(|| OsString::from("release"));
    assert_eq!(placed(root.path(), &[], &none).expect("none"), []);
    std::fs::create_dir(root.path().join(".cargo")).expect("made");
    let configuration = root.path().join(CONFIGURATION);
    std::fs::write(
        &configuration,
        include_str!("../../../../.cargo/config.toml"),
    )
    .expect("written");
    let krate = root.path().join("crates/atomos-a");
    std::fs::create_dir_all(&krate).expect("made");
    let sysroot = root.path().join("target/sysroot").into_os_string();
    for directory in [root.path(), &krate] {
        let handed = placed(directory, &[], &tier).expect("handed");
        assert_eq!(handed.len(), 5, "{handed:?}");
        assert_eq!(handed[0], (TIER, OsString::from("release")));
        assert_eq!(handed[1].0, "CFLAGS_x86_64_unknown_linux_gnu");
        assert_eq!(handed[2].0, "CFLAGS_x86_64_unknown_linux_gnuasan");
        assert_eq!(handed[3].0, "CFLAGS_x86_64_unknown_linux_gnutsan");
        assert_eq!(handed[4], ("ATOMOS_SYSROOT", sysroot.clone()));
    }
    let names: Vec<&str> = placed_names().collect();
    assert_eq!(names[..PLACED.len()], PLACED);
    assert_eq!(
        names[PLACED.len()..],
        [
            LIBRARY_PATH,
            "CFLAGS_x86_64_unknown_linux_gnu",
            "CFLAGS_x86_64_unknown_linux_gnuasan",
            "CFLAGS_x86_64_unknown_linux_gnutsan",
            "ATOMOS_SYSROOT"
        ]
    );
    let callers = |name: &str| (!PLACED.contains(&name)).then(|| OsString::from("/the/caller-s"));
    assert_eq!(
        placed(&krate, &[], &callers).expect("handed"),
        [("ATOMOS_SYSROOT", sysroot)]
    );
    std::fs::write(&configuration, "[build]\n").expect("written");
    let refused = placed(&krate, &[], &none).expect_err("refused");
    assert!(
        matches!(&refused, Unplaced::Configuration { path, .. } if path == &configuration),
        "{refused:?}"
    );
    assert!(
        atomos_error::said(&refused).contains("line 1"),
        "{}",
        atomos_error::said(&refused)
    );
    std::fs::remove_file(&configuration).expect("removed");
    std::fs::create_dir(&configuration).expect("made");
    assert!(matches!(
        placed(&krate, &[], &none),
        Err(Unplaced::Read { path, .. }) if path == configuration
    ));
}

/// A message of cargo's that the build script of `package` ran, naming
/// `linked` to the linker, where it names any.
fn executed(package: &str, linked: Option<&[&str]>) -> String {
    let paths = linked.map_or_else(String::new, |linked| {
        format!(
            ",\"linked_paths\":[{}]",
            linked
                .iter()
                .map(|path| format!("\"{path}\""))
                .collect::<Vec<_>>()
                .join(",")
        )
    });
    format!(
        "{{\"reason\":\"build-script-executed\",\"package_id\":\"path+file:///w/{package}#0.1.0\",\
         \"linked_libs\":[]{paths},\"cfgs\":[],\"env\":[],\"out_dir\":\"/t/debug/build/{package}/out\"}}\n"
    )
}

/// Verifies: REQ-CI-6121. Technique: partition -- a directory inside
/// the build's profile directory, one in the target directory outside
/// it, one of the machine's, one beside it whose name only begins as the
/// profile directory's does; each kind of search path cargo's `-L`
/// takes, none, and a word before `=` that is no kind; a message with no
/// `linked_paths`, one with none named, another kind of message, a line
/// that is no JSON; several build scripts, a directory named twice alike
/// and one under two kinds. Oracle: cargo's own path (The Cargo Book,
/// "Environment variables", "Dynamic library paths"), measured on a
/// build VM with cargo 1.101 as its runner `printenv` said it to a test
/// program whose two build scripts named what the first build here
/// names: what was named, once, ordered as written path by path, the
/// kind taken off, what lies inside the profile directory alone, a
/// directory under two kinds twice.
#[test]
fn the_loader_s_path_is_what_the_build_scripts_named_inside_the_profile_directory() {
    let (out, other) = ("/t/debug/build/a/1/out", "/t/debug/build/b/2/out");
    let first = [format!("native={other}/bb")];
    let second = [
        format!("native={out}/zz"),
        format!("all={out}/aa"),
        format!("{out}/mm"),
        format!("dependency={out}/kk"),
        "native=/usr/lib/x86_64-linux-gnu".to_owned(),
        format!("native={out}/zz"),
        "native=/t/outside-profile".to_owned(),
        format!("native={out}/twice"),
        format!("all={out}/twice"),
    ];
    let measured = [
        executed("b", Some(&first.each_ref().map(String::as_str))),
        executed("a", Some(&second.each_ref().map(String::as_str))),
    ]
    .concat();
    let profile = Path::new("/t/debug");
    assert_eq!(
        linked(&measured, profile),
        [
            format!("{out}/mm"),
            format!("{out}/aa"),
            format!("{out}/twice"),
            format!("{out}/kk"),
            format!("{out}/twice"),
            format!("{out}/zz"),
            format!("{other}/bb"),
        ]
        .map(PathBuf::from)
    );
    let messages = [
        executed(
            "atomos-zfs",
            Some(&[
                "native=/t/debug/build/x/out/lib",
                "crate=/t/debug/crate",
                "unknown=/t/debug/unknown",
            ]),
        ),
        executed("atomos-a", None),
        executed("atomos-b", Some(&[])),
        "{\"reason\":\"compiler-artifact\",\"linked_paths\":[\"native=/t/debug/artifact\"]}\n"
            .to_owned(),
        "not JSON\n".to_owned(),
        executed(
            "atomos-c",
            Some(&[
                "framework=/t/debug/framework",
                "/t/debug/bare",
                "native=/t/debug-other/lib",
                "native=/t/debug/build/x/out/lib",
            ]),
        ),
    ]
    .concat();
    assert_eq!(
        linked(&messages, profile),
        [
            "/t/debug/bare",
            "/t/debug/crate",
            "/t/debug/framework",
            "/t/debug/build/x/out/lib",
        ]
        .map(PathBuf::from)
    );
    assert_eq!(
        linked(&messages, Path::new("/elsewhere")),
        Vec::<PathBuf>::new()
    );
    assert_eq!(linked("", profile), Vec::<PathBuf>::new());
}

/// Verifies: REQ-CI-6121. Technique: partition -- the directories of a
/// build, none, one that cannot be on the loader's path; a program
/// started with what is placed, and one started with nothing placed,
/// whose caller has a path of its own. Oracle: specification and
/// `ld.so(8)` -- the loader's path the build's directories alone, a
/// colon between, after what the stage placed and before cargo's
/// configuration; never the caller's, which is withheld as the runner's;
/// a directory holding a colon refused by its name.
#[test]
fn a_program_the_driver_starts_is_handed_the_loader_s_path_of_its_build_alone() {
    let root = tempfile::tempdir().expect("a directory of the test's own");
    std::fs::create_dir(root.path().join(".cargo")).expect("made");
    std::fs::write(
        root.path().join(CONFIGURATION),
        include_str!("../../../../.cargo/config.toml"),
    )
    .expect("written");
    let linked = [
        PathBuf::from("/t/b/sysroot-libraries"),
        PathBuf::from("/t/a"),
    ];
    // The caller has a path of its own: it is never asked for.
    let caller = |name: &str| match name {
        TIER => Some(OsString::from("feature")),
        LIBRARY_PATH => Some(OsString::from("/the/caller-s")),
        _ => None,
    };
    let handed = placed(root.path(), &linked, &caller).expect("handed");
    let names: Vec<&str> = handed.iter().map(|(name, _)| *name).collect();
    assert_eq!(
        names,
        [
            TIER,
            LIBRARY_PATH,
            "CFLAGS_x86_64_unknown_linux_gnu",
            "CFLAGS_x86_64_unknown_linux_gnuasan",
            "CFLAGS_x86_64_unknown_linux_gnutsan",
            "ATOMOS_SYSROOT"
        ]
    );
    assert_eq!(handed[1].1, "/t/b/sysroot-libraries:/t/a");
    let none = placed(root.path(), &[], &caller).expect("handed");
    assert!(
        none.iter().all(|(name, _)| *name != LIBRARY_PATH),
        "{none:?}"
    );
    let colon = PathBuf::from("/t/a:b");
    let refused =
        placed(root.path(), &[linked[0].clone(), colon.clone()], &caller).expect_err("refused");
    assert!(
        matches!(&refused, Unplaced::Unsearchable { path } if *path == colon),
        "{refused:?}"
    );
    assert_eq!(
        atomos_error::said(&refused),
        "/t/a:b holds a `:`, which the loader's path LD_LIBRARY_PATH separates directories by"
    );
    // What a program is started with: the build's path where it is
    // handed one, and no path at all where none is -- this test's own
    // runner gave it one, which it never hands on.
    let said = |handed: &[(&'static str, OsString)]| {
        let program = handed.iter().fold(
            crate::process::Program::new("/bin/sh")
                .args(["-c", "printf '%s' \"${LD_LIBRARY_PATH-none}\""]),
            |program, (name, value)| program.env(name, value),
        );
        let said = program
            .output(atomos_testkit::timeout::Timeout::Start.duration())
            .expect("ran");
        assert!(said.exit.success());
        String::from_utf8_lossy(&said.output).into_owned()
    };
    assert_eq!(said(&handed), "/t/b/sysroot-libraries:/t/a");
    assert_eq!(said(&none), "none");
}

/// `test`'s two groups under `scope`, empty, the kernel having killed
/// `killed` of its processes in each: they hold three mebibytes beside
/// five of page cache on the file lists -- a sixth, shared memory, lies
/// on the anonymous ones -- and one: four; the kernel's most of each a
/// mebibyte past what it charges it now, nine and two: eleven.
fn held(scope: &Path, test: &str, killed: (u64, u64)) {
    for (group, current, stat, killed) in [
        (
            "tests",
            "8388608\n",
            "anon 2097152\nfile 6291456\nshmem 1048576\ninactive_file 5242880\n\
             active_file 0\nslab_reclaimable 0\n",
            killed.0,
        ),
        (
            "builds",
            "1048576\n",
            "anon 1048576\nfile 0\nshmem 0\ninactive_file 0\nactive_file 0\n\
             slab_reclaimable 0\n",
            killed.1,
        ),
    ] {
        let at = scope.join(group).join(test);
        std::fs::create_dir_all(&at).expect("made");
        std::fs::write(at.join("memory.current"), current).expect("written");
        // The kernel's most, ever: a mebibyte past what it holds now.
        let peak = current.trim().parse::<u64>().expect("a count") + (1 << 20);
        std::fs::write(at.join("memory.peak"), format!("{peak}\n")).expect("written");
        std::fs::write(at.join("memory.stat"), stat).expect("written");
        std::fs::write(
            at.join("memory.events"),
            format!("low 0\nhigh 0\nmax 0\noom {killed}\noom_kill {killed}\noom_group_kill 0\n"),
        )
        .expect("written");
        std::fs::write(at.join("cgroup.events"), "populated 0\nfrozen 0\n").expect("written");
        // The files the kernel gives every group, which ending it writes.
        std::fs::write(at.join("cgroup.kill"), "").expect("written");
        std::fs::write(at.join("cgroup.procs"), "").expect("written");
    }
}

/// The status and the held measure, the first and third words of test
/// `name`'s `.done` in `here`.
fn ended_as(here: &Path, name: &str) -> (String, String) {
    let done = std::fs::read_to_string(here.join(format!("{name}.done"))).expect("its end written");
    let fields: Vec<String> = done.split_whitespace().map(str::to_owned).collect();
    (fields[0].clone(), fields[2].clone())
}

/// The second line of test `name`'s `.done` in `here`: the kernel's most.
fn kernel(here: &Path, name: &str) -> String {
    let done = std::fs::read_to_string(here.join(format!("{name}.done"))).expect("its end");
    done.lines().nth(1).expect("a second line").to_owned()
}

/// Verifies: REQ-CI-490, REQ-CI-641, REQ-CI-642. Technique: scenario (a
/// run laid in control groups, its groups read), decision table (a
/// test failed or passed; the kernel killing none of its processes,
/// some, or its count not read). Oracle: specification: a test born
/// through the driver, what its groups held that the kernel cannot give
/// back at once the most it held, its groups emptied, a group that
/// cannot be emptied said; what the kernel killed of a test's for want
/// of memory said after what the test said, beside a red with the words
/// "no verdict: its machine was killed for memory"; the most a test
/// held kept as its need only where it is known that nothing of it was
/// killed; nothing said of a test it killed nothing of; the held measure
/// and the kernel's most said in the run's log as each test ends.
#[test]
fn a_laid_test_is_born_through_the_driver_and_measured_in_its_groups() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let here = directory.path();
    let driver = driver_in(here);
    let binary = here.join("program");
    atomos_testkit::executable::write(
        &binary,
        "#!/bin/sh\necho \"$@\"\n[ \"$2\" != killed ]\n",
        0o755,
    );
    let scope = here.join("scope");
    // The kernel killed nothing of `measured`'s, a process in the tests'
    // group of `killed`'s, which failed, and two in the builds' group of
    // `survived`'s, which passed.
    for (test, killed) in [
        ("measured", (0, 0)),
        ("killed", (1, 0)),
        ("survived", (0, 2)),
    ] {
        held(&scope, test, killed);
    }
    emptied(&scope, "spared", 0);
    // A test whose groups were never made: nothing measured, and its
    // groups said, as they cannot be emptied.
    let run_of = asked(here, &binary, Some(&scope), &driver);
    let tests = ["measured", "killed", "survived", "unmade", "spared"];
    let (output, kept) = Output::kept(false);
    let most = run(
        &run_of,
        tests.map(named).to_vec(),
        |_| Need::Measured(1),
        &output,
    )
    .expect("ran");
    assert_eq!(most, 3, "three at a time, as the run allows");
    let done = |name: &str| ended_as(here, name);
    let ended = |status: &str, peak: &str| (status.to_owned(), peak.to_owned());
    assert_eq!(done("measured"), ended("0", "4"), "the most it held");
    assert_eq!(done("killed"), ended("1", "-"), "cut short: not kept");
    assert_eq!(done("survived"), ended("0", "-"), "cut short: not kept");
    assert_eq!(done("unmade"), ended("0", "-"), "not known to be whole");
    assert_eq!(done("spared"), ended("0", "0"), "nothing held");
    // The kernel's most beside it, on its second line: read wherever the
    // groups are there, a test killed for memory among them, as what was
    // charged, never kept as a need.
    assert_eq!(kernel(here, "measured"), format!("{} 11", super::PEAK));
    assert_eq!(kernel(here, "killed"), "kernel-peak 11");
    assert_eq!(kernel(here, "unmade"), "kernel-peak -", "no groups");
    assert_eq!(kernel(here, "spared"), "kernel-peak -", "its most not read");
    assert_eq!(
        std::fs::read_to_string(here.join("measured.born")).expect("born through the driver"),
        "measured\n"
    );
    let said =
        |name: &str| std::fs::read_to_string(here.join(format!("{name}.log"))).expect("said");
    assert_eq!(
        said("killed"),
        "--exact killed --test-threads=1\n\
         no verdict: its machine was killed for memory -- the kernel killed 1 of this test's \
         processes for want of memory within the host's memory (oom_kill of its groups' \
         memory.events): a machine of the test's that ended without a word may have been \
         killed so, rather than hang; the most it held is not kept as its need\n"
    );
    assert_eq!(
        said("survived"),
        "--exact survived --test-threads=1\n\
         the kernel killed 2 of this test's processes for want of memory within the host's \
         memory (oom_kill of its groups' memory.events): a machine of the test's that ended \
         without a word may have been killed so, rather than hang; the most it held is not \
         kept as its need\n",
        "a test that passed has its verdict"
    );
    for (name, why) in [
        ("measured", "nothing said where nothing was killed"),
        ("unmade", "nothing said of kills it cannot count"),
        ("spared", "nothing said where nothing was killed"),
    ] {
        assert_eq!(
            said(name),
            format!("--exact {name} --test-threads=1\n"),
            "{why}"
        );
    }
    for group in ["tests", "builds"] {
        assert_eq!(
            std::fs::read_to_string(scope.join(group).join("measured/cgroup.kill"))
                .expect("killed"),
            "1"
        );
    }
    // The stage's display says each kill and each count it cannot read,
    // and each test's held measure beside the kernel's most as it ends.
    let status = kept.status();
    for line in [
        "measured: held 4 MiB, kernel peak 11 MiB".to_owned(),
        "killed: held not known, kernel peak 11 MiB".to_owned(),
        "unmade: held not known, kernel peak not known".to_owned(),
        "spared: held 0 MiB, kernel peak not known".to_owned(),
        format!("killed: {}", said("killed").lines().nth(1).expect("said")),
        format!(
            "survived: {}",
            said("survived").lines().nth(1).expect("said")
        ),
        "unmade: whether the kernel killed any of its processes for want of memory is not \
         known, and the most it held is not kept as its need: "
            .to_owned(),
    ] {
        assert!(status.contains(&line), "{line:?} in {status:?}");
    }
}

/// Verifies: REQ-CI-641, REQ-CI-642. Technique: decision table (the
/// run's own group's count of kills grown while a laid test ran; not
/// readable as a test ended; not readable as one started). Oracle:
/// specification: a kill in the run's own group while a test ran keeps
/// none of its peak and stands beside its red with the words "no
/// verdict"; a count that cannot be read keeps no peak either.
#[test]
fn a_kill_in_the_run_s_own_group_while_a_test_ran_keeps_none_of_its_peak() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let here = directory.path();
    let driver = driver_in(here);
    let binary = here.join("program");
    let events = here.join("groups/run.scope/memory.events");
    atomos_testkit::executable::write(
        &binary,
        format!(
            "#!/bin/sh\necho \"$@\"\ncase \"$2\" in\n\
             windowed) printf 'low 0\\nhigh 0\\nmax 0\\noom 3\\noom_kill 3\\noom_group_kill 0\\n' >'{0}'; exit 1 ;;\n\
             unread) rm '{0}' ;;\nesac\n",
            events.display()
        ),
        0o755,
    );
    let scope = here.join("scope");
    let tests = ["windowed", "unread", "started_unread"];
    for test in tests {
        held(&scope, test, (0, 0));
    }
    // One at a time, in order: the first kills, the second takes the
    // count away as it runs, the third starts without one.
    let run_of = Run {
        jobs: 1,
        ..asked(here, &binary, Some(&scope), &driver)
    };
    let (output, kept) = Output::kept(false);
    run(
        &run_of,
        tests.map(named).to_vec(),
        |_| Need::Measured(1),
        &output,
    )
    .expect("ran");
    let done = |name: &str| {
        let done = std::fs::read_to_string(here.join(format!("{name}.done"))).expect("its end");
        let fields: Vec<String> = done.split_whitespace().map(str::to_owned).collect();
        (fields[0].clone(), fields[2].clone())
    };
    let ended = |status: &str, peak: &str| (status.to_owned(), peak.to_owned());
    assert_eq!(done("windowed"), ended("1", "-"), "killed while it ran");
    assert_eq!(done("unread"), ended("0", "-"), "not known as it ended");
    assert_eq!(
        done("started_unread"),
        ended("0", "-"),
        "not known as it started"
    );
    let said =
        |name: &str| std::fs::read_to_string(here.join(format!("{name}.log"))).expect("said");
    assert_eq!(
        said("windowed"),
        "--exact windowed --test-threads=1\n\
         no verdict: its machine was killed for memory -- the kernel killed 3 of the \
         processes in the run's own group for want of memory within the host's memory while \
         this test ran (oom_kill of its memory.events, 0 as it started and 3 as it ended): a machine of the \
         test's that ended without a word may have been killed so, rather than hang; the most \
         it held is not kept as its need\n"
    );
    for name in ["unread", "started_unread"] {
        assert_eq!(
            said(name),
            format!("--exact {name} --test-threads=1\n"),
            "nothing said of kills it cannot count"
        );
    }
    // The stage's display says the kill and each count it cannot read.
    let status = kept.status();
    let windowed = format!(
        "windowed: {}",
        said("windowed").lines().nth(1).expect("said")
    );
    assert!(status.contains(&windowed), "{windowed:?} in {status:?}");
    for name in ["unread", "started_unread"] {
        let unknown = format!(
            "{name}: whether the kernel killed any of its processes for want of memory is \
             not known, and the most it held is not kept as its need: "
        );
        assert!(status.contains(&unknown), "{unknown:?} in {status:?}");
    }
}

/// Verifies: REQ-CI-490. Technique: fault injection (the test's log
/// gone as it ends). Oracle: specification: a kill of the kernel's that
/// cannot be said after what the test said fails the run, naming the
/// log.
#[test]
fn a_kill_that_cannot_be_said_after_what_the_test_said_fails_the_run() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let here = directory.path();
    let driver = driver_in(here);
    let binary = here.join("program");
    atomos_testkit::executable::write(
        &binary,
        format!("#!/bin/sh\nrm '{}'/\"$2.log\"\n", here.display()),
        0o755,
    );
    let scope = here.join("scope");
    emptied(&scope, "gone", 1);
    let run_of = asked(here, &binary, Some(&scope), &driver);
    let error = run(
        &run_of,
        vec![named("gone")],
        |_| Need::Measured(1),
        &Output::kept(false).0,
    )
    .expect_err("unsaid");
    assert!(
        matches!(&error, Error::Unwritten(test, log, _)
            if test == "gone" && *log == here.join("gone.log")),
        "{}",
        atomos_error::said(&error)
    );
}

/// Verifies: REQ-CI-490. Technique: partition (a bounded group over
/// the run, none). Oracle: specification: a kill is said within the
/// tightest bound over the run, else within the host's memory.
#[test]
fn a_kill_is_said_within_the_tightest_bound_or_the_host_s_memory() {
    assert_eq!(within(None), "the host's memory");
    assert_eq!(
        within(Some((Path::new("/sys/fs/cgroup/user.slice"), 1 << 30))),
        "the bound of /sys/fs/cgroup/user.slice"
    );
}

/// Verifies: REQ-CI-641. Technique: partition (a test in its groups,
/// one in none; a group that cannot be read). Oracle: specification: a
/// test's processes are those of its groups where it runs in any, else
/// its first and their descendants; a group that cannot be read has
/// none.
#[test]
fn a_test_s_processes_are_its_groups_or_else_its_first_and_their_descendants() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let here = directory.path();
    let groups = [here.join("tests/t"), here.join("builds/t")];
    for (group, procs) in groups.iter().zip(["41\n", "52\n53\n"]) {
        std::fs::create_dir_all(group).expect("made");
        std::fs::write(group.join("cgroup.procs"), procs).expect("written");
    }
    for (pid, children) in [(7, "8"), (8, "")] {
        let task = here.join(format!("processes/{pid}/task/{pid}"));
        std::fs::create_dir_all(&task).expect("made");
        std::fs::write(task.join("children"), children).expect("written");
    }
    let host = host_with(here, 4096);
    let mut found = processes(Some(&groups), Some(7), &host);
    found.sort_unstable();
    assert_eq!(found, vec![41, 52, 53], "its groups', not its first's");
    assert_eq!(processes(None, Some(7), &host), vec![7, 8]);
    assert_eq!(processes(None, None, &host), Vec::<u32>::new());
    let unread = [groups[0].clone(), here.join("gone")];
    assert_eq!(processes(Some(&unread), Some(7), &host), vec![41]);
}

/// Verifies: REQ-CI-490, REQ-CI-570. Technique: equivalence classes of
/// a test's end (failed, passed) and of the records' place (one that
/// can be made, one under a file). Oracle: specification: a failed
/// test's record holds what it said, its secret withheld, as
/// `output.log` and its `.done` as `ended`; a passed test keeps none; a
/// record that cannot be made is said and fails nothing; every test, a
/// program of its own started as the run starts it, is told the file it
/// names its case in and everything the stage and the driver placed for
/// it (`PLACED`), each by the variable the test kit and the tests read.
#[test]
fn a_failed_test_keeps_what_it_said_in_its_record_and_a_passed_one_nothing() {
    assert_eq!(super::CASE, atomos_testkit::case::VARIABLE);
    assert_eq!(super::ORACLES, atomos_testkit::oracle::ENVIRONMENT);
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let here = directory.path();
    let binary = here.join("qemu-0123");
    atomos_testkit::executable::write(
        &binary,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"${}\" \"${}\" \"${}\" \"${}\" \"${}\" \"${}\" >\"$2.told\"\n\
             case \"$2\" in fails) echo '| a table |'; echo 'panicked at {}' >&2; \
             exit 101 ;; esac\n",
            super::CASE,
            PLACED[0],
            PLACED[1],
            PLACED[2],
            PLACED[3],
            PLACED[4],
            ["gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"].concat()
        ),
        0o755,
    );
    let records = here.join("records");
    let oracles = here.join("oracles");
    let run_of = Run {
        placed: vec![
            (ORACLES, oracles.clone().into_os_string()),
            (
                crate::run::RECORDS_VARIABLE,
                records.clone().into_os_string(),
            ),
            (crate::inputs::RUN, OsString::from("/run/ci/1-2")),
            (TIER, OsString::from("release")),
            (MEASUREMENT, OsString::from("/run/ci/measured")),
        ],
        ..asked(here, &binary, None, &binary)
    };
    run(
        &run_of,
        vec![named("fails"), named("passes")],
        |_| Need::Measured(1),
        &Output::kept(false).0,
    )
    .expect("ran");
    let kept = records.join("qemu-0123/fails");
    assert_eq!(
        std::fs::read_to_string(kept.join("output.log")).expect("kept"),
        "| a table |\npanicked at <withheld>\n"
    );
    let ended = std::fs::read_to_string(kept.join("ended")).expect("kept");
    assert!(ended.starts_with("101 "), "{ended}");
    assert_eq!(
        ended,
        std::fs::read_to_string(here.join("fails.done")).expect("its end")
    );
    assert!(!records.join("qemu-0123/passes").exists());
    assert_eq!(
        std::fs::read_to_string(here.join("passes.told")).expect("told"),
        format!(
            "{}\n{}\n{}\n/run/ci/1-2\nrelease\n/run/ci/measured\n",
            here.join("passes.case").display(),
            oracles.display(),
            records.display()
        )
    );
    // Records under a file: nothing kept, the run's end unchanged.
    let file = here.join("a-file");
    std::fs::write(&file, "").expect("written");
    let unkept = Run {
        placed: vec![(crate::run::RECORDS_VARIABLE, file.clone().into_os_string())],
        ..run_of
    };
    run(
        &unkept,
        vec![named("fails")],
        |_| Need::Measured(1),
        &Output::kept(false).0,
    )
    .expect("ran all the same");
    assert!(file.is_file());
    assert!(
        super::kept_in(&file.join("x"), here, "fails", "101 0 - 0\n").is_err(),
        "a record under a file cannot be made"
    );
}

/// Verifies: REQ-CI-490. Technique: fault injection. Oracle:
/// specification: a program that cannot be started is written as a
/// shell writes one, its reason said; a broker that cannot listen and
/// a result that cannot be written fail the run.
#[test]
fn a_program_that_cannot_start_a_broker_that_cannot_listen_and_an_unwritable_result_are_said() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let here = directory.path();
    let nowhere = here.join("no-such-program");
    let run_of = asked(here, &nowhere, None, &nowhere);
    // Estimated above any room: the run names its host too small for
    // it as it starts (`outgrown`), and it runs alone all the same.
    assert_eq!(
        run(
            &run_of,
            vec![named("a")],
            |_| Need::Measured(u64::MAX),
            &Output::kept(false).0
        )
        .expect("ran"),
        0
    );
    assert_eq!(
        std::fs::read_to_string(here.join("a.done")).expect("written"),
        format!("{UNSTARTED} 0 - 0\nkernel-peak -\n")
    );
    assert!(
        std::fs::read_to_string(here.join("a.log"))
            .expect("said")
            .contains("no-such-program"),
    );
    let unlistened = Run {
        sockets: Some(here.join("gone")),
        ..run_of.clone()
    };
    let error = run(
        &unlistened,
        vec![named("a")],
        |_| Need::Measured(1),
        &Output::kept(false).0,
    )
    .expect_err("no socket");
    assert!(
        matches!(error, Error::Broker { .. }),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(error.status(), 1);
    let unwritable = Run {
        results: here.join("gone"),
        ..run_of
    };
    let error = run(
        &unwritable,
        vec![named("a")],
        |_| Need::Measured(1),
        &Output::kept(false).0,
    )
    .expect_err("no results");
    assert!(
        matches!(error, Error::Unwritten(..)),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(Error::Interrupted(15).status(), 143);
    assert_eq!(Error::Interrupted(200).status(), u8::MAX);
}

/// A runner of `run_of` whose ledger is `ledger`, its broker listening where
/// the run names no directory: under `/tmp`, however deep `TMPDIR` lies.
fn runner_of<'a>(run_of: &'a Run, ledger: Ledger, output: &'a Output) -> Runner<'a> {
    let (sender, events) = std::sync::mpsc::channel();
    Runner {
        run: run_of,
        output,
        broker: Broker::listening(None, sender.clone()).expect("listening"),
        events,
        sender,
        ledger,
        pending: VecDeque::new(),
        again: BTreeSet::new(),
        unjudged: 0,
        running: std::collections::BTreeMap::new(),
        answers: std::collections::BTreeMap::new(),
        stuck: None,
        others: false,
        looked_at: std::time::Instant::now(),
        most: 0,
    }
}

/// `runner`'s next event, a test's end, handled.
fn its_end_handled(runner: &mut Runner<'_>) {
    let ended = runner
        .events
        .recv_timeout(atomos_testkit::timeout::Timeout::Start.duration())
        .expect("it ended");
    runner.handled(ended).expect("handled");
}

/// Verifies: REQ-CI-641. Technique: state transition (a run stuck, at one
/// look and the next; the test ended by the run, ended again in its run
/// once more). Oracle: specification: a run stuck at two looks on the same
/// requests ends the test admitted last that holds a reservation, answers
/// its requests nothing, says it as no verdict and starts it once more,
/// fresh and admitted by what it was measured at; stopped again, it ends
/// without a verdict, its first stop kept before.
#[test]
fn a_run_stuck_at_two_looks_ends_the_last_holder_without_a_verdict_and_starts_it_once_more() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let here = directory.path();
    let binary = here.join("program");
    atomos_testkit::executable::write(
        &binary,
        "#!/bin/sh\necho \"$2 ran\"\nexec sleep 60\n",
        0o755,
    );
    let run_of = asked(here, &binary, None, here);
    let mut ledger = Ledger::new(100);
    ledger.admit(0, 10);
    let output = Output::kept(false).0;
    let mut runner = runner_of(&run_of, ledger, &output);
    runner
        .started(1, named("stopped"), Need::Measured(10))
        .expect("started");
    // Stopped once it said it ran.
    let log = here.join("stopped.log");
    assert!(atomos_testkit::watched::until(
        here,
        atomos_testkit::timeout::Timeout::Start.duration(),
        || std::fs::read_to_string(&log).is_ok_and(|said| said.contains("stopped ran"))
    ));
    let plenty = super::ledger::Free {
        mebibytes: u64::MAX,
        own: None,
        resident: BTreeMap::new(),
    };
    for (account, ticket, mebibytes) in [(0, 1, 50), (1, 2, 40)] {
        runner
            .ledger
            .ask(account, ticket, (mebibytes, Beside::Held))
            .expect("asked");
    }
    assert_eq!(runner.ledger.granted(&plenty), vec![1, 2]);
    let mut theirs = Vec::new();
    for (account, ticket) in [(0, 3), (1, 4)] {
        runner
            .ledger
            .ask(account, ticket, (30, Beside::Held))
            .expect("asked");
        let (ours, their) = UnixStream::pair().expect("a pair");
        runner
            .answers
            .insert(ticket, (account, std::sync::Arc::new(ours)));
        theirs.push(their);
    }
    runner.settled().expect("settled");
    runner.looked(None).expect("a look");
    assert_eq!(runner.stuck, Some(vec![3, 4]), "stuck at one look");
    runner.looked(None).expect("the next");
    assert_eq!(runner.stuck, None);
    assert_eq!(
        runner.ledger.waiting(),
        vec![3],
        "test 1's request taken away"
    );
    its_end_handled(&mut runner);
    assert_eq!(
        runner.pending.iter().collect::<Vec<_>>(),
        [&(named("stopped"), Need::Measured(70))],
        "once more, by the most it held and asked for at once"
    );
    assert_eq!(runner.unjudged, 1);
    assert!(
        !here.join("stopped.done").exists(),
        "no end written for its stop"
    );
    let said = || std::fs::read_to_string(here.join("stopped.log")).expect("said");
    assert!(
        said().starts_with(&format!("stopped ran\n{}", super::CUT)),
        "{}",
        said()
    );
    drop(runner.answers.remove(&3));
    // The run's end of each pair is gone: what each was told is read to
    // its end.
    let answers: Vec<String> = theirs
        .iter_mut()
        .map(|their| {
            let mut said = String::new();
            their.read_to_string(&mut said).expect("read");
            said
        })
        .collect();
    assert_eq!(
        answers,
        ["", ""],
        "neither answered: test 1 was ended, not told"
    );
    stopped_again(&mut runner, here);
}

/// `runner`'s test `stopped`, pending once more after the run stopped it,
/// started fresh after what it said the first time and stopped again: it
/// ends without a verdict, both its runs' words kept in `here`.
fn stopped_again(runner: &mut Runner<'_>, here: &Path) {
    let said = || std::fs::read_to_string(here.join("stopped.log")).expect("said");
    let (test, need) = runner.pending.pop_front().expect("pending");
    runner.started(2, test, need).expect("started once more");
    assert_eq!(
        runner.ledger.counted(2),
        70,
        "admitted by what it was measured at"
    );
    // Killed once it said it ran again.
    assert!(
        atomos_testkit::watched::until(
            here,
            atomos_testkit::timeout::Timeout::Start.duration(),
            || said().matches("stopped ran").count() == 2
        ),
        "{}",
        said()
    );
    let running = runner.running.get_mut(&2).expect("running");
    running.cut = true;
    running.started.kill();
    its_end_handled(runner);
    assert!(runner.pending.is_empty(), "never a third time");
    assert_eq!(runner.unjudged, 2);
    assert_eq!(
        std::fs::read_to_string(here.join("stopped.done")).expect("written"),
        "137 0 - 0\n"
    );
    assert_eq!(said().matches("stopped ran").count(), 2, "{}", said());
    assert!(
        said().contains("stopped so once before, and ends without a verdict"),
        "{}",
        said()
    );
}

/// Verifies: REQ-CI-641. Technique: partition (marked as stopped by the
/// run, and ended by a failure of its own first; passed). Oracle:
/// specification: only a test the run ended by its signal has no verdict;
/// one that ended by its own status keeps it, and runs once.
#[test]
fn a_test_that_ended_by_its_own_status_keeps_its_verdict_though_the_run_stopped_it() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let here = directory.path();
    let binary = here.join("program");
    atomos_testkit::executable::write(
        &binary,
        "#!/bin/sh\necho \"$2 ran\"\ncase \"$2\" in passes) exit 0 ;; esac\nexit 101\n",
        0o755,
    );
    let run_of = asked(here, &binary, None, here);
    for (test, status) in [("failed", "101"), ("passes", "0")] {
        let output = Output::kept(false).0;
        let mut runner = runner_of(&run_of, Ledger::new(100), &output);
        runner
            .started(0, named(test), Need::Declared)
            .expect("started");
        runner.running.get_mut(&0).expect("running").cut = true;
        its_end_handled(&mut runner);
        assert!(runner.pending.is_empty(), "{test} runs once");
        assert_eq!(runner.unjudged, 0);
        let done = std::fs::read_to_string(here.join(format!("{test}.done"))).expect("written");
        assert!(done.starts_with(&format!("{status} ")), "{done}");
        assert_eq!(
            std::fs::read_to_string(here.join(format!("{test}.log"))).expect("said"),
            format!("{test} ran\n"),
            "nothing said of {test} but its own"
        );
    }
}

/// Verifies: REQ-CI-641, REQ-TEST-876. Technique: state transition
/// (the worlds of one test, asking apart, more than the room holds,
/// at one look and the next). Oracle: specification: a world that
/// waits for its test's other worlds to end is never refused for
/// them, and is granted at their end.
#[test]
fn worlds_asking_apart_wait_through_every_look_for_each_other_s_end() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let here = directory.path();
    let run_of = asked(here, here, None, here);
    let (sender, events) = std::sync::mpsc::channel();
    let mut ledger = Ledger::new(100);
    ledger.admit(0, 60);
    let mut runner = Runner {
        run: &run_of,
        output: &Output::kept(false).0,
        broker: Broker::listening(None, sender.clone()).expect("listening"),
        events,
        sender,
        ledger,
        pending: VecDeque::new(),
        again: BTreeSet::new(),
        unjudged: 0,
        running: std::collections::BTreeMap::new(),
        answers: std::collections::BTreeMap::new(),
        stuck: None,
        others: false,
        looked_at: std::time::Instant::now(),
        most: 0,
    };
    let mut theirs = Vec::new();
    for ticket in 1..=3 {
        let (ours, their) = UnixStream::pair().expect("a pair");
        runner
            .handled(Event::Asked {
                ticket,
                account: 0,
                mebibytes: 60,
                beside: Beside::Apart,
                declares: false,
                answer: std::sync::Arc::new(ours),
            })
            .expect("asked");
        runner.settled().expect("settled");
        theirs.push(their);
    }
    for _ in 0..3 {
        runner.looked(None).expect("a look");
        assert_eq!(runner.stuck, None, "the first world ends without them");
    }
    assert_eq!(runner.ledger.waiting(), vec![2, 3]);
    for (ended, next) in [(1, 2), (2, 3)] {
        runner.handled(Event::Gone(ended)).expect("its end");
        runner.settled().expect("settled");
        assert!(!runner.ledger.waiting().contains(&next), "{next} granted");
    }
    drop(runner);
    for mut their in theirs {
        let mut said = String::new();
        their.read_to_string(&mut said).expect("read");
        assert_eq!(said, "granted\n");
    }
}

/// Verifies: REQ-CI-641. Technique: state transition (a world asking
/// apart past what its test's declaration leaves beside the machines the
/// test holds: beside a machine its harness holds for it, and beside a
/// world that ends without it, before and at its bound). Oracle:
/// specification: a request within its test's declaration that what stands
/// beside it never lets fit is refused at once, and one waiting for worlds
/// that end without it is refused once it has waited as long as its test's
/// deadline, each answered with what the test declared, what its machines
/// hold and what it asks.
#[test]
fn a_world_waiting_within_its_declaration_for_what_stands_beside_it_is_refused_with_the_figures() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let here = directory.path();
    let binary = here.join("program");
    atomos_testkit::executable::write(&binary, "#!/bin/sh\nexec sleep 60\n", 0o755);
    let run_of = asked(here, &binary, None, here);
    let output = Output::kept(false).0;
    let mut runner = runner_of(&run_of, Ledger::new(100), &output);
    runner
        .started(0, named("worlds"), Need::Declared)
        .expect("started");
    let plenty = super::ledger::Free {
        mebibytes: u64::MAX,
        own: None,
        resident: BTreeMap::new(),
    };
    // Declared at 60: a machine its harness holds beside what it asks next,
    // and a world that ends without the next.
    runner.ledger.declare(0, 1, 60).expect("declared");
    runner.ledger.ask(0, 2, (30, Beside::Held)).expect("asked");
    runner.ledger.ask(0, 3, (20, Beside::Apart)).expect("asked");
    assert_eq!(runner.ledger.granted(&plenty), vec![1, 2, 3]);
    let mut asked_apart = |ticket, mebibytes| {
        let (ours, their) = UnixStream::pair().expect("a pair");
        runner
            .handled(Event::Asked {
                ticket,
                account: 0,
                mebibytes,
                beside: Beside::Apart,
                declares: false,
                answer: std::sync::Arc::new(ours),
            })
            .expect("asked");
        runner.settled().expect("settled");
        their
    };
    // 31 beside the 30 held for it never fits the 60: refused at once.
    let at_once = asked_apart(4, 31);
    // 20 fits once the world of 20 has ended: it waits.
    let bounded = asked_apart(5, 20);
    assert_eq!(runner.ledger.waiting(), vec![5], "the second waits");
    runner.settled().expect("settled");
    assert_eq!(runner.ledger.waiting(), vec![5], "still within its bound");
    runner.running.get_mut(&0).expect("running").deadline = Duration::ZERO;
    runner.settled().expect("settled");
    assert_eq!(runner.ledger.waiting(), Vec::<u64>::new(), "taken away");
    let said = |mut their: UnixStream| {
        let mut answer = String::new();
        their.read_to_string(&mut answer).expect("read");
        answer
    };
    assert_eq!(
        said(at_once),
        "refused 31 MiB would wait within the 60 MiB its test declared for its machines, \
         which hold 50 MiB of them, and what it waits for was asked beside it, not apart: that \
         stands until it is up, so it never fits -- machines that stand at once are declared \
         together\n"
    );
    assert_eq!(
        said(bounded),
        "refused 20 MiB waited within the 60 MiB its test declared for its machines, which hold \
         50 MiB of them, as long as the test's deadline of 0 s: what it waits for, asked apart, \
         did not end -- machines that stand at once are declared together\n"
    );
    runner.running.get_mut(&0).expect("running").started.kill();
    its_end_handled(&mut runner);
}

/// Verifies: REQ-CI-641. Technique: state transition (the host's free
/// memory below a request, then above it). Oracle: specification: the
/// host's free memory is read at each decision, and a machine it cannot
/// hold waits, unanswered, until it can.
#[test]
fn a_machine_waits_while_the_host_has_not_its_memory_free_and_is_granted_once_it_has() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let here = directory.path();
    let mut run_of = asked(here, here, None, here);
    run_of.host = host_with(here, 10);
    let (sender, events) = std::sync::mpsc::channel();
    let mut ledger = Ledger::new(100);
    ledger.admit(0, 10);
    let mut runner = Runner {
        run: &run_of,
        output: &Output::kept(false).0,
        broker: Broker::listening(None, sender.clone()).expect("listening"),
        events,
        sender,
        ledger,
        pending: VecDeque::new(),
        again: BTreeSet::new(),
        unjudged: 0,
        running: std::collections::BTreeMap::new(),
        answers: std::collections::BTreeMap::new(),
        stuck: None,
        others: false,
        looked_at: std::time::Instant::now(),
        most: 0,
    };
    let (ours, mut theirs) = UnixStream::pair().expect("a pair");
    runner
        .handled(Event::Asked {
            ticket: 1,
            account: 0,
            mebibytes: 50,
            beside: Beside::Held,
            declares: false,
            answer: std::sync::Arc::new(ours),
        })
        .expect("asked");
    runner.settled().expect("settled");
    assert_eq!(runner.ledger.waiting(), vec![1], "ten free hold no fifty");
    runner.looked(None).expect("a look");
    runner.looked(None).expect("the next");
    assert_eq!(
        runner.ledger.waiting(),
        vec![1],
        "never refused for the host"
    );
    host_with(here, 60);
    runner.settled().expect("settled");
    assert_eq!(runner.ledger.waiting(), Vec::<u64>::new());
    // The grant is written as it is decided: read without waiting.
    theirs.set_nonblocking(true).expect("not waited on");
    let mut said = [0; 8];
    std::io::Read::read_exact(&mut theirs, &mut said).expect("its answer, written already");
    assert_eq!(&said, b"granted\n");
    // A host whose memory cannot be read ends the run, saying so.
    std::fs::remove_file(here.join("meminfo")).expect("removed");
    let (ours, _theirs) = UnixStream::pair().expect("a pair");
    runner
        .handled(Event::Asked {
            ticket: 2,
            account: 0,
            mebibytes: 1,
            beside: Beside::Held,
            declares: false,
            answer: std::sync::Arc::new(ours),
        })
        .expect("asked");
    let error = runner.settled().expect_err("unread");
    assert!(
        atomos_error::said(&error).starts_with(&format!(
            "what the run's machines have room for could not be read: {} could not be read: ",
            here.join("meminfo").display()
        )),
        "{}",
        atomos_error::said(&error)
    );
}

/// Verifies: REQ-CI-641. Technique: boundary-value (the largest
/// estimate equal to the room, and a mebibyte above it; two tests above
/// it, the larger named; no test) and partition (the host named or
/// not; a test never measured). Oracle: specification: brief guestroom item 4 and its review
/// (finding 3) -- a host too small for a test is named once, as the run
/// starts.
#[test]
fn a_host_too_small_for_a_test_is_named_once_as_the_run_starts() {
    let tests = |estimates: &[(&str, u64)]| -> VecDeque<(Test, Need)> {
        estimates
            .iter()
            .map(|(name, needs)| (named(name), Need::Measured(*needs)))
            .collect()
    };
    let room = 20 * 1024;
    assert_eq!(
        super::outgrown(Some("laptop"), room, &tests(&[("a", 4096), ("b", room)])),
        None
    );
    assert_eq!(super::outgrown(None, room, &tests(&[])), None);
    assert_eq!(
        super::outgrown(
            Some("laptop"),
            room,
            &tests(&[("a", 4096), ("plane", room + 1), ("b", room)])
        ),
        Some(
            "the run's room on laptop, 20\u{a0}GiB, is too small for 1 of its 3 test(s): the \
             largest, plane, is estimated at 20.1\u{a0}GiB -- the most it held or reserved at once \
             in its last runs; each runs alone, and a machine larger than the room is refused"
                .to_owned()
        )
    );
    assert_eq!(
        super::outgrown(
            None,
            room,
            &tests(&[
                ("seven", 28 * 1024),
                ("plane", 33 * 1024),
                ("eight", 33 * 1024)
            ])
        ),
        Some(
            "the run's room on this host, 20\u{a0}GiB, is too small for 3 of its 3 test(s): the \
             largest, plane, is estimated at 33\u{a0}GiB -- the most it held or reserved at once \
             in its last runs; each runs alone, and a machine larger than the room is refused"
                .to_owned()
        )
    );
    // A test never measured says nothing of the host as the run starts:
    // its declaration is refused before any machine of it starts, where it
    // is larger than the room.
    let mut never = tests(&[("a", 4096)]);
    never.push_back((named("never"), Need::Declared));
    assert_eq!(super::outgrown(None, room, &never), None);
}

/// Verifies: REQ-CI-641. Technique: partition (what says the room: the
/// host's room for guests, the run's own group, a group above it it
/// shares; the host named or not). Oracle: specification: the room is
/// said with the host it is on and where it came from -- the host's
/// with each term it keeps beside its guests -- and a run whose room
/// cannot be read starts nothing.
#[test]
fn the_room_is_said_with_its_source_and_an_unread_room_starts_nothing() {
    use super::room::{Kept, Said};
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let here = directory.path();
    let kept = Kept {
        total: 257_728,
        dirty: 4096,
        kernel: 20_389,
        working: 20_480,
    };
    assert_eq!(
        super::said_room(Some("atomos-build24"), kept.room(), Said::Host(kept)),
        "the machines' room on atomos-build24: 207\u{a0}GiB, the host's memory, 251\u{a0}GiB, \
         less what it keeps beside its guests: 4\u{a0}GiB of data waiting to be written, \
         19.9\u{a0}GiB the kernel holds and keeps free, and 20\u{a0}GiB the build's working \
         set; no control \
         group bounds the run tighter; what the host has free, and what every bounded group \
         has left, is read at every grant"
    );
    let slice = here.join("groups/gate.slice");
    assert_eq!(
        super::said_room(None, 100 * 1024 + 100, Said::Own(&slice)),
        format!(
            "the machines' room on this host: 100\u{a0}GiB, what the run's own control group {} \
             has left of its bound; what the host has free, and what every bounded group has \
             left, is read at every grant",
            slice.display()
        )
    );
    let user = here.join("groups/user.slice");
    assert_eq!(
        super::said_room(
            Some("atomos-build17"),
            231_936,
            Said::Shared(&user, 453 << 29)
        ),
        format!(
            "the machines' room on atomos-build17: 226\u{a0}GiB, the bound of {}, which the \
             run shares with others (226\u{a0}GiB); what the host has free, and what every bounded \
             group has left, is read at every grant",
            user.display()
        )
    );
    host_with(here, 4096);
    std::fs::create_dir_all(slice.join("run.scope")).expect("made");
    for group in [slice.clone(), slice.join("run.scope")] {
        std::fs::write(group.join("cgroup.controllers"), "memory\n").expect("written");
    }
    std::fs::write(slice.join("run.scope/memory.max"), "max\n").expect("written");
    std::fs::write(slice.join("memory.max"), format!("{}\n", 239_u64 << 30)).expect("written");
    std::fs::write(here.join("cgroup"), "0::/gate.slice/run.scope\n").expect("written");
    let bounded = super::room::Host::of(&kernel_in(here)).expect("of");
    // Its group's files unread: the run starts no test.
    let run_of = Run {
        host: bounded,
        ..asked(here, here, None, here)
    };
    let error = run(
        &run_of,
        vec![named("never")],
        |_| Need::Measured(1),
        &Output::kept(false).0,
    )
    .expect_err("unread");
    assert!(
        matches!(error, Error::Room(_)),
        "{}",
        atomos_error::said(&error)
    );
    assert!(!here.join("never.log").exists(), "nothing started");
    // Its groups read, and what the host keeps unread: nothing starts
    // either.
    let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
    let there = elsewhere.path();
    let unkept = Run {
        host: host_with(there, 4096),
        ..asked(there, there, None, there)
    };
    std::fs::remove_file(there.join("zoneinfo")).expect("removed");
    let error = run(
        &unkept,
        vec![named("never")],
        |_| Need::Measured(1),
        &Output::kept(false).0,
    )
    .expect_err("unkept");
    assert!(
        atomos_error::said(&error).starts_with(&format!(
            "what the run's machines have room for could not be read: {} could not be read: ",
            there.join("zoneinfo").display()
        )),
        "{}",
        atomos_error::said(&error)
    );
    assert!(!there.join("never.log").exists(), "nothing started");
}

/// Verifies: REQ-CI-641. Technique: partition over the events. Oracle:
/// specification: a request of no running test and one that is no
/// request are refused, saying why; a signal the run noted ends it.
#[test]
fn a_request_of_no_test_and_a_line_that_is_no_request_are_refused_and_a_signal_ends_the_run() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let here = directory.path();
    let binary = here.join("program");
    atomos_testkit::executable::write(&binary, "#!/bin/sh\nexec sleep 60\n", 0o755);
    let run_of = asked(here, &binary, None, here);
    let output = Output::kept(false).0;
    let mut runner = runner_of(&run_of, Ledger::new(4096), &output);
    let answered = |event: Event, runner: &mut Runner<'_>| runner.handled(event).expect("handled");
    let asking = |ticket: u64, account: usize, mebibytes: u64, declares: bool| {
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        let event = Event::Asked {
            ticket,
            account,
            mebibytes,
            beside: Beside::Held,
            declares,
            answer: std::sync::Arc::new(ours),
        };
        (event, theirs)
    };
    // The run's end of each pair is gone once it is answered: what it was
    // told is read to its end.
    let heard = |mut theirs: UnixStream| {
        let mut said = String::new();
        theirs.read_to_string(&mut said).expect("read");
        said
    };
    let (event, theirs) = asking(9, 4, 1, false);
    answered(event, &mut runner);
    assert_eq!(heard(theirs), "refused no test of account 4 runs\n");
    // A test that runs: its machine before its declaration, its
    // declaration larger than the room, then its declaration, a second,
    // and a machine past it are each refused, saying why.
    runner
        .started(4, named("declares"), Need::Declared)
        .expect("started");
    let (event, theirs) = asking(10, 4, 1, false);
    answered(event, &mut runner);
    assert_eq!(
        heard(theirs),
        "refused 1 MiB asked before its test declared its machines: a test declares what they \
         are given before the first starts (atomos_testkit::qemu::declared)\n"
    );
    let (event, theirs) = asking(11, 4, 4097, true);
    answered(event, &mut runner);
    assert_eq!(
        heard(theirs),
        "refused 4097 MiB is more than the run's room of 4096 MiB on this host, which the run \
         said as it started: it never fits there, and is not waited for\n"
    );
    // The host named where its kernel names it.
    std::fs::write(here.join("hostname"), "atomos-build24\n").expect("written");
    let (event, theirs) = asking(12, 4, 4097, true);
    answered(event, &mut runner);
    assert_eq!(
        heard(theirs),
        "refused 4097 MiB is more than the run's room of 4096 MiB on atomos-build24, which the \
         run said as it started: it never fits there, and is not waited for\n"
    );
    let (event, declared) = asking(13, 4, 1024, true);
    runner.handled(event).expect("handled");
    runner.settled().expect("settled");
    assert_eq!(runner.ledger.declared(4), Some(1024));
    let (event, theirs) = asking(14, 4, 64, true);
    answered(event, &mut runner);
    assert_eq!(
        heard(theirs),
        "refused 64 MiB declared again: a test declares its machines once\n"
    );
    let (event, theirs) = asking(15, 4, 1025, false);
    answered(event, &mut runner);
    assert_eq!(
        heard(theirs),
        "refused 1025 MiB would take its test's machines past the 1024 MiB it declared, 0 MiB of \
         them held or asked for already\n"
    );
    assert_eq!(runner.ledger.waiting(), Vec::<u64>::new());
    drop(declared);
    runner.running.get_mut(&4).expect("running").started.kill();
    its_end_handled(&mut runner);
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    runner
        .handled(Event::Unread {
            said: "release\n".to_owned(),
            answer: std::sync::Arc::new(ours),
        })
        .expect("handled");
    assert_eq!(
        heard(theirs),
        "refused \"release\\n\" is no request: reserve <account> <mebibytes> [apart], or declare \
         <account> <mebibytes>\n"
    );
    runner
        .handled(Event::Gone(9))
        .expect("nothing to give back");
    runner
        .handled(Event::Ended(4, std::time::Instant::now(), None))
        .expect("no such test");
    runner.looked(None).expect("nothing runs");
    let error = runner.looked(Some(15)).expect_err("a signal");
    assert!(
        matches!(error, Error::Interrupted(15)),
        "{}",
        atomos_error::said(&error)
    );
}

/// Verifies: REQ-CI-6121. Technique: partition -- a version with a
/// pre-release and a build's metadata, one with neither; several
/// authors and none; every field written and none. Oracle:
/// specification, The Cargo Book, "Environment variables Cargo sets for
/// crates": the manifest's directory and file, the version's parts by the semantic version's
/// grammar, the authors joined by `:`, a field the manifest leaves out
/// told empty -- each by its name of `CARGO_TOLD`, in its order.
#[test]
fn cargo_tells_a_program_every_field_of_its_package() {
    let members: crate::deps::metadata::Members = atomos_json::from_slice(
        br#"{"packages": [
            {"id": "a", "name": "atomos-a", "version": "1.20.3-rc.1-two+build.5",
             "source": null, "manifest_path": "/w/crates/atomos-a/Cargo.toml",
             "license": "Apache-2.0", "license_file": "LICENCE",
             "authors": ["First", "Second"], "description": "What it is",
             "homepage": "home", "repository": "repository", "rust_version": "1.101",
             "readme": "README.md"},
            {"id": "b", "name": "atomos-b", "version": "0.1.0", "source": null,
             "manifest_path": "/w/crates/atomos-b/Cargo.toml", "license": null,
             "description": null, "readme": null}
        ], "workspace_members": ["a", "b"], "workspace_root": "/w",
           "target_directory": "/w/target"}"#,
    )
    .expect("its form");
    let told: Vec<Vec<(&str, String)>> = members
        .members()
        .map(|package| {
            crate::flakes::enter::told(package)
                .into_iter()
                .map(|(name, value)| (name, value.to_string_lossy().into_owned()))
                .collect()
        })
        .collect();
    let names: Vec<&str> = told[0].iter().map(|(name, _)| *name).collect();
    assert_eq!(names, crate::flakes::enter::CARGO_TOLD);
    let values = |told: &[(&str, String)]| -> Vec<String> {
        told.iter().map(|(_, value)| value.clone()).collect()
    };
    assert_eq!(
        values(&told[0]),
        [
            "/w/crates/atomos-a",
            "/w/crates/atomos-a/Cargo.toml",
            "1.20.3-rc.1-two+build.5",
            "1",
            "20",
            "3",
            "rc.1-two",
            "First:Second",
            "atomos-a",
            "What it is",
            "home",
            "repository",
            "Apache-2.0",
            "LICENCE",
            "1.101",
            "README.md",
        ]
    );
    assert_eq!(
        values(&told[1]),
        [
            "/w/crates/atomos-b",
            "/w/crates/atomos-b/Cargo.toml",
            "0.1.0",
            "0",
            "1",
            "0",
            "",
            "",
            "atomos-b",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
        ]
    );
}

/// Verifies: REQ-CI-6121. Technique: partition -- the loader's path with
/// a build's directories and without, a profile known and not; a
/// program in cargo's `deps` and one elsewhere; a build script that set
/// variables, one that set none, one whose message says no `env`,
/// another kind of message and a line that is no JSON. Oracle:
/// specification, cargo's own path and layout (The Cargo Book, "Dynamic library paths", "Build
/// cache"): the build's directories, then the profile's, then the
/// toolchain's; what each script set, by its package.
#[test]
fn the_loader_s_path_and_a_script_s_variables_are_cargo_s() {
    let toolchain = Path::new("/r/lib/rustlib/x86_64-unknown-linux-gnu/lib");
    let profile = Path::new("/t/debug");
    assert_eq!(
        super::library_path(
            &[PathBuf::from("/t/debug/build/a/out")],
            Some(profile),
            toolchain
        ),
        [Path::new("/t/debug/build/a/out"), profile, toolchain]
    );
    assert_eq!(super::library_path(&[], None, toolchain), [toolchain]);
    assert_eq!(
        super::profile_of(Path::new("/t/debug/deps/window-0123")),
        Some(profile)
    );
    assert_eq!(super::profile_of(Path::new("/t/debug/window")), None);
    assert_eq!(super::profile_of(Path::new("/")), None);
    let messages = concat!(
        "{\"reason\":\"build-script-executed\",\"package_id\":\"a 1\",",
        "\"env\":[[\"ONE\",\"1\"],[\"TWO\",\"two words\"],[\"BROKEN\"]]}\n",
        "{\"reason\":\"build-script-executed\",\"package_id\":\"b 1\",\"env\":[]}\n",
        "{\"reason\":\"build-script-executed\",\"package_id\":\"c 1\"}\n",
        "{\"reason\":\"compiler-artifact\",\"package_id\":\"d 1\",\"env\":[[\"X\",\"x\"]]}\n",
        "not JSON\n",
    );
    let scripts = super::scripts(messages);
    assert_eq!(
        scripts,
        super::Scripts::from([(
            "a 1".to_owned(),
            vec![
                (OsString::from("ONE"), OsString::from("1")),
                (OsString::from("TWO"), OsString::from("two words"))
            ]
        )])
    );
}

/// Verifies: REQ-CI-6121. Technique: partition -- a compiler that
/// answers, one that fails, one that cannot be started; a directory
/// that holds no workspace. Oracle: specification: the answer's line
/// as the directory, and each failure refused by what failed.
#[test]
fn the_toolchain_and_the_packages_are_asked_or_refused_by_what_failed() {
    let root = tempfile::tempdir().expect("a directory of the test's own");
    let answering = crate::process::Program::new("/bin/sh").args([
        "-c",
        "printf '/r/lib/rustlib/h/lib\\n'",
        "--",
    ]);
    assert_eq!(
        super::target_libdir(answering).expect("said"),
        Path::new("/r/lib/rustlib/h/lib")
    );
    let failed = super::target_libdir(crate::process::Program::new("/bin/sh").args([
        "-c",
        "echo no >&2; exit 3",
        "--",
    ]))
    .expect_err("failed");
    assert!(
        matches!(&failed, Unplaced::Toolchain { status: 3, said } if said == "no"),
        "{failed:?}"
    );
    let unstarted = super::target_libdir(crate::process::Program::new(root.path().join("none")))
        .expect_err("not started");
    assert!(matches!(unstarted, Unplaced::Unasked(_)), "{unstarted:?}");
    let none = super::told(
        root.path(),
        &crate::process::Program::cargo(),
        &super::Scripts::new(),
    )
    .expect_err("no workspace");
    assert!(matches!(none, Unplaced::Packages(_)), "{none:?}");
    assert_eq!(
        atomos_error::said(&none).split(": ").next(),
        Some("what cargo tells a program of its package")
    );
}

/// A workspace of one package, `probe`, every field of whose manifest
/// is written, whose build script names a directory to the linker in
/// its output and one of the machine's and sets a variable, and whose
/// test program `record` writes its whole environment on its output.
fn probe(root: &Path) {
    let files = [
        (
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/probe\"]\nresolver = \"3\"\n",
        ),
        (
            "crates/probe/Cargo.toml",
            "[package]\nname = \"probe\"\nversion = \"1.2.3-rc.1\"\nedition = \"2024\"\n\
             authors = [\"First Author\", \"Second Author\"]\n\
             description = \"A package whose every field cargo tells its programs\"\n\
             homepage = \"home of the probe\"\nrepository = \"repository of the probe\"\n\
             license = \"Apache-2.0\"\nlicense-file = \"LICENCE\"\nrust-version = \"1.85\"\n\
             readme = \"README.md\"\npublish = false\n\n\
             [[test]]\nname = \"record\"\nharness = false\n",
        ),
        ("crates/probe/LICENCE", "Apache-2.0\n"),
        ("crates/probe/README.md", "# probe\n"),
        ("crates/probe/src/lib.rs", ""),
        (
            "crates/probe/build.rs",
            "fn main() {\n    let out = std::env::var(\"OUT_DIR\").unwrap_or_default();\n    \
             println!(\"cargo::rustc-link-search=native={out}/libraries\");\n    \
             println!(\"cargo::rustc-link-search=native=/usr/lib\");\n    \
             println!(\"cargo::rustc-env=PROBE_SET_BY_ITS_SCRIPT=as the script set it\");\n}\n",
        ),
        (
            "crates/probe/tests/record.rs",
            "use std::io::Write as _;\nuse std::os::unix::ffi::OsStrExt as _;\n\n\
             fn main() {\n    let mut out = std::io::stdout().lock();\n    \
             for (name, value) in std::env::vars_os() {\n        \
             let _ = out.write_all(name.as_bytes());\n        \
             let _ = out.write_all(b\"=\");\n        \
             let _ = out.write_all(value.as_bytes());\n        \
             let _ = out.write_all(b\"\\0\");\n    }\n}\n",
        ),
        (
            CONFIGURATION,
            include_str!("../../../../.cargo/config.toml"),
        ),
    ];
    for (path, text) in files {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
        std::fs::write(path, text).expect("written");
    }
}

/// An environment as `record` wrote it: `<name>=<value>`, each ended by
/// a NUL.
fn recorded(output: &[u8]) -> BTreeMap<String, String> {
    output
        .split(|byte| *byte == 0)
        .filter(|pair| !pair.is_empty())
        .filter_map(|pair| {
            let pair = String::from_utf8_lossy(pair);
            pair.split_once('=')
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
        })
        .collect()
}

/// The variables in which a program the driver starts itself may
/// differ from what cargo's own test run hands it, each with why: the
/// test hands its cargo the probe's own target directory, which no
/// program of the probe's is told by the driver -- the driver's cargo
/// and its programs share the caller's, the one the driver builds into
/// (`crate::flakes::target`). Every other difference is none that is
/// meant.
const MEANT: [(&str, &str); 1] = [(
    "CARGO_TARGET_DIR",
    "the test's cargo builds the probe into a directory of its own; the driver's programs are \
     handed the caller's, which the driver's own cargo builds into",
)];

/// Verifies: REQ-CI-6121. Technique: differential -- one real `cargo
/// test` of a package every field of whose manifest is written and
/// whose build script names a directory to the linker and sets a
/// variable, its test program recording the whole environment it was
/// started with, beside the same program started by the driver's one
/// starter after the flakes stage's reading of the same build.
/// Oracle: reference, cargo itself: every variable the same in both, but
/// those [`MEANT`] names, each with its reason; the package's variables, the
/// loader's path -- the script's directory in the build, the profile's,
/// the toolchain's -- and the script's variable among them.
#[test]
fn a_program_the_driver_starts_sees_what_cargo_s_own_test_run_gives_it() {
    let root = tempfile::tempdir().expect("a directory of the test's own");
    probe(root.path());
    let target = root.path().join("target");
    // The cargo that built these tests, handed none of the flags of the
    // build that runs them -- the coverage stage's among them
    // (`atomos_cargo::environment::UNINHERITED`).
    let cargo = atomos_cargo::environment::UNINHERITED
        .iter()
        .fold(
            crate::process::Program::cargo(),
            crate::process::Program::env_remove,
        )
        .env("CARGO_TARGET_DIR", &target);
    let within = atomos_testkit::timeout::Timeout::Build.duration();
    // The lock, written by the one call that writes one, which cargo's
    // global `--locked` would refuse ([`crate::process::Program::cargo`]).
    let locked =
        crate::process::Program::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
            .env("CARGO_TARGET_DIR", &target)
            .args(["generate-lockfile", "--offline"])
            .current_dir(root.path())
            .output(within)
            .expect("cargo ran");
    assert!(
        locked.exit.success(),
        "{}",
        String::from_utf8_lossy(&locked.errors)
    );
    // The driver's reading of the build, as the flakes stage reads it.
    let mut said = String::new();
    let built = crate::flakes::built(
        &cargo,
        (root.path(), &target),
        &crate::flakes::Scope::Every,
        within,
        &mut |line| said.push_str(line),
    );
    let built = built.unwrap_or_else(|error| panic!("{}: {said}", atomos_error::said(&error)));
    let unit = built
        .units
        .iter()
        .find(|unit| unit.target == "test/record")
        .expect("the probe's record");
    // The caller's own variables of what is placed -- a run's records,
    // its directory -- are the driver's to hand, never cargo's: none
    // here, so that both sides are started alike. The driver's program is
    // started without the flags of the build that runs these tests too, as
    // the test's cargo is: both sides start from one environment, the one a
    // driver started outside that build has -- else a coverage run's
    // `RUSTC_WRAPPER` reaches the driver's side alone.
    let placed = placed(root.path(), &built.linked, &|_| None).expect("placed");
    let started = super::as_cargo_runs(
        atomos_cargo::environment::UNINHERITED.iter().fold(
            crate::process::Program::new(&unit.program),
            crate::process::Program::env_remove,
        ),
        &unit.directory,
        &placed,
        &built.told,
    )
    .output(within)
    .expect("started");
    assert!(started.exit.success());
    let driver = recorded(&started.output);
    // cargo's own test run of the same program.
    let ran = cargo
        .args(["test", "--locked", "--offline", "--test", "record"])
        .current_dir(root.path())
        .output(within)
        .expect("cargo ran");
    assert!(
        ran.exit.success(),
        "{}",
        String::from_utf8_lossy(&ran.errors)
    );
    let cargo = recorded(&ran.output);
    let differing: Vec<String> = cargo
        .keys()
        .chain(driver.keys())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter(|name| cargo.get(*name) != driver.get(*name))
        .filter(|name| MEANT.iter().all(|(meant, _)| meant != name))
        .map(|name| {
            format!(
                "{name}: cargo {:?}, the driver {:?}",
                cargo.get(name),
                driver.get(name)
            )
        })
        .collect();
    assert_eq!(differing, Vec::<String>::new(), "differences not meant");
    // What the comparison holds is there: the package's variables, the
    // script's, and cargo's whole loader's path.
    for name in crate::flakes::enter::CARGO_TOLD {
        assert!(driver.contains_key(name), "{name} told");
    }
    assert_eq!(driver["CARGO_PKG_VERSION_PRE"], "rc.1");
    assert_eq!(driver["CARGO_PKG_AUTHORS"], "First Author:Second Author");
    assert_eq!(driver["PROBE_SET_BY_ITS_SCRIPT"], "as the script set it");
    let path: Vec<&str> = driver[LIBRARY_PATH].split(':').collect();
    assert_eq!(path.len(), 3, "{path:?}");
    assert!(path[0].ends_with("/out/libraries"), "{path:?}");
    assert_eq!(Path::new(path[1]), target.join("debug"));
    assert!(path[2].contains("/lib/rustlib/"), "{path:?}");
}

/// Verifies: REQ-CI-6121. Technique: partition -- an acceptance run's
/// crate that is the workspace's member, a directory below it that is
/// none; a process of the driver's that hands on what it was handed.
/// Oracle: specification: the member's package told, by its directory,
/// with the toolchain's libraries on the loader's path; a directory no
/// member holds refused by its name; what cargo told this test handed
/// on, which `crate::process` withholds otherwise.
#[test]
fn an_acceptance_run_s_crate_is_told_as_cargo_tells_it() {
    let root = tempfile::tempdir().expect("a directory of the test's own");
    std::fs::create_dir_all(root.path().join("src/inner")).expect("made");
    std::fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname = \"atomos-probe\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
         [workspace]\n",
    )
    .expect("written");
    std::fs::write(root.path().join("src/lib.rs"), "").expect("written");
    // A program where cargo lays one, in the probe's own directory.
    let profile = root.path().join("built").join("debug");
    let binary = profile.join("deps").join("probe-0123");
    let (placed, told) = super::handed(root.path(), &binary).expect("handed");
    let path = placed
        .iter()
        .find(|(name, _)| *name == LIBRARY_PATH)
        .map(|(_, path)| path.to_string_lossy().into_owned())
        .expect("a loader's path");
    let parts: Vec<&str> = path.split(':').collect();
    assert_eq!(parts.len(), 2, "{path}");
    assert_eq!(Path::new(parts[0]), profile);
    assert!(parts[1].contains("/lib/rustlib/"), "{path}");
    let package = &told[root.path()];
    assert!(
        package.contains(&(
            OsString::from("CARGO_PKG_NAME"),
            OsString::from("atomos-probe")
        )),
        "{package:?}"
    );
    let inner = root.path().join("src/inner");
    let refused = super::handed(&inner, &binary).expect_err("no member");
    assert!(
        matches!(&refused, Unplaced::Unpackaged { directory } if *directory == inner),
        "{refused:?}"
    );
    // What cargo told this test, handed on by name.
    let printed = |program: crate::process::Program| {
        let said = program
            .output(atomos_testkit::timeout::Timeout::Start.duration())
            .expect("ran");
        String::from_utf8_lossy(&said.output).into_owned()
    };
    let probe = || {
        crate::process::Program::new("/bin/sh")
            .args(["-c", "printf '%s' \"${CARGO_PKG_NAME-none}\""])
    };
    assert_eq!(printed(super::handed_on(probe())), env!("CARGO_PKG_NAME"));
    assert_eq!(printed(probe()), "none");
}

/// Verifies: REQ-CI-6121. Technique: inspection of the sources, over
/// every place the driver starts a test program itself. Oracle:
/// specification -- the requirement's one environment: each place
/// starts its programs by `as_cargo_runs` and hands what was placed no
/// other way, and no code of the crate tells a program a variable of
/// cargo's by its name, so no stage starts a test program with an
/// environment of its own.
#[test]
fn every_test_program_the_driver_starts_itself_is_started_one_way() {
    let starters = [
        ("admission/mod.rs", include_str!("mod.rs")),
        ("flakes/mod.rs", include_str!("../flakes/mod.rs")),
        ("flakes/rounds.rs", include_str!("../flakes/rounds.rs")),
        ("budgets/mod.rs", include_str!("../budgets/mod.rs")),
    ];
    let folded = ["program.env(", "name, value)"].concat();
    let start = ["as_cargo_runs", "("].concat();
    for (file, text) in starters {
        // The code, without its tests.
        let code = text
            .split("\n#[cfg(test)]\nmod tests")
            .next()
            .unwrap_or(text);
        let defined = file == "admission/mod.rs";
        assert!(
            code.matches(&start).count() > usize::from(defined),
            "{file} starts no test program by {start}"
        );
        if !defined {
            assert_eq!(
                code.matches(&folded).count(),
                0,
                "{file} hands what was placed to a program of its own accord"
            );
        }
    }
    let told = crate::flakes::enter::CARGO_TOLD.map(|name| format!(".env(\"{name}\""));
    let mut telling = Vec::new();
    let mut directories = vec![std::path::PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src"
    ))];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(&directory).expect("the crate's sources are read") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                directories.push(path);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                let text = std::fs::read_to_string(&path).expect("a source is read");
                if told.iter().any(|told| text.contains(told.as_str())) {
                    telling.push(path);
                }
            }
        }
    }
    assert_eq!(
        telling,
        Vec::<std::path::PathBuf>::new(),
        "a test program told a variable of cargo's elsewhere"
    );
}
