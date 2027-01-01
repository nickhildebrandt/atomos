// SPDX-License-Identifier: Apache-2.0

//! The tests a stage runs of a test program, end to end: what its listing
//! names less what it ignores, the measurements stage's ignored alone, a
//! listing the driver's `gating` cannot read refused, and the effect
//! stage's runner, `cargo xtask __acceptance`, run with `--ignored` or
//! without, a test born in its group, and a run asked out of its form.

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

use crate::common::Said;
use crate::{Fixture, PROGRAM, TOOLS};

/// A test program as libtest lists one with two tests it ignores, each
/// written in its whole listing as any other is: a measurement that asks
/// the world outside the host, in the module `real_world`, and a person's
/// wait, measured by hand. A file beside it,
/// named for it and a fault, makes it fail as that fault says:
/// `.ignored-fails` its `--ignored` listing, `.whole-fails` its whole
/// listing after its first line, `.garbled` the whole listing written as
/// no libtest writes one.
const LISTING_PROGRAM: &str = r#"#!/bin/sh
case "$*" in
    "--list --ignored --format terse")
        [ -e "$0.ignored-fails" ] && exit 101
        echo "real_world::asks_the_real_quad9: test"
        echo "the_desktop_s_time_to_serve: test" ;;
    "--list --format terse")
        [ -e "$0.whole-fails" ] && { echo "routed::serves_its_network: test"; exit 101; }
        [ -e "$0.garbled" ] && { echo "running 3 tests"; exit 0; }
        printf 'routed::serves_its_network: test\nreal_world::asks_the_real_quad9: test\n'
        printf 'sealed::keeps_its_key: test\nthe_desktop_s_time_to_serve: test\n'
        printf 'a_benchmark: bench\n' ;;
    *) echo "unexpected: $*" >&2; exit 64 ;;
esac
"#;

/// `tests_to_run` of the repository's own `ci/legacy.sh`, run with this
/// driver on the program at `program` and `asked` after it: its status and
/// what it said.
fn tests_to_run(program: &std::path::Path, asked: &[&str]) -> Said {
    let script =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/legacy.sh"))
            .expect("ci/legacy.sh read");
    let start = script
        .find("\ntests_to_run() {\n")
        .expect("ci/legacy.sh defines tests_to_run");
    let end = start + script[start..].find("\n}\n").expect("tests_to_run ends");
    let function = &script[start..end + 3];
    Run::new("bash")
        .args(["-c", &format!("{function}tests_to_run \"$@\""), "_"])
        .args([program])
        .args(asked)
        .env("ATOMOS_CI_DRIVER", PROGRAM)
        .timeout(Timeout::Start)
        .output()
        .expect("bash ran")
        .into()
}

/// §5d rule 33, end to end: the tests a stage runs of a test program by
/// their names are those it lists less those it ignores -- an ignored test
/// run by its name without `--ignored` is not run and its program exits
/// 0, which the effect stage took for a pass while it listed with `--list`
/// alone -- and the measurements stage's are the ignored alone, of the
/// module `real_world` where it names it: a person's wait measured by hand
/// on a quiet machine (rule 45) is none of them; a listing that fails
/// fails, rather than run no test.
#[test]
fn a_stage_runs_no_ignored_test_by_its_name_and_the_measurements_stage_the_ignored_alone() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let program = directory.path().join("qemu-0123");
    atomos_testkit::executable::write(&program, LISTING_PROGRAM, 0o755);

    let said = tests_to_run(&program, &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(
        said.output, "routed::serves_its_network\nsealed::keeps_its_key\n",
        "{said:?}"
    );

    let said = tests_to_run(&program, &["--ignored"]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(
        said.output, "real_world::asks_the_real_quad9\nthe_desktop_s_time_to_serve\n",
        "{said:?}"
    );

    // The measurements stage's, asked as the stage asks: the ignored of
    // the module `real_world` of a target the driver's list names none of;
    // of the target whose tests it names, refused while the program lists
    // them not -- a test renamed or moved fails the stage, never leaves it.
    let said = tests_to_run(
        &program,
        &[
            "--measurements",
            "--package",
            "atomos-cli",
            "--test",
            "elsewhere",
        ],
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(said.output, "real_world::asks_the_real_quad9\n", "{said:?}");
    let said = tests_to_run(
        &program,
        &[
            "--measurements",
            "--package",
            "atomos-cli",
            "--test",
            "qemu",
        ],
    );
    assert_eq!((said.code, said.output.as_str()), (Some(1), ""), "{said:?}");

    // Whichever listing fails, or whatever the driver cannot read, the
    // function fails, and its caller runs nothing.
    for fault in ["ignored-fails", "whole-fails", "garbled"] {
        let marker = directory.path().join(format!("qemu-0123.{fault}"));
        std::fs::write(&marker, "").expect("written");
        for asked in [
            &[][..],
            &["--ignored"],
            &[
                "--measurements",
                "--package",
                "atomos-cli",
                "--test",
                "elsewhere",
            ],
        ] {
            let said = tests_to_run(&program, asked);
            assert_eq!(said.code, Some(1), "{fault} {asked:?}: {said:?}");
        }
        std::fs::remove_file(&marker).expect("removed");
    }
}

/// The driver's `__gating` read as it is misused, and a listing it cannot
/// read refused: no list of tests from what is no program's listing.
#[test]
fn the_driver_s_gating_refuses_what_is_no_listing() {
    let fixture = Fixture::new(TOOLS);
    // Read as GNU's getopt_long reads it: `--test --x` names the target
    // `--x`, so only what the reader refuses is here.
    for arguments in [
        &["__gating"][..],
        &["__gating", "--ignored"],
        &["__gating", "-x", "y", "z"],
        &["__gating", "--ignored", "--module", "real_world", "ignored"],
        &[
            "__gating",
            "--measurements",
            "--package",
            "atomos-cli",
            "--test",
            "qemu",
        ],
        &[
            "__gating",
            "--measurements",
            "--package",
            "atomos-cli",
            "ignored",
        ],
        &[
            "__gating",
            "--package",
            "atomos-cli",
            "--test",
            "qemu",
            "ignored",
        ],
        &[
            "__gating",
            "--ignored",
            "--measurements",
            "--package",
            "atomos-cli",
            "--test",
            "qemu",
            "ignored",
        ],
    ] {
        let said = fixture.xtask(arguments, &[]);
        assert_eq!(said.code, Some(3), "{arguments:?}: {said:?}");
        assert!(
            said.errors
                .contains("Try 'cargo xtask __gating --help' for more information."),
            "{said:?}"
        );
    }
    let said = fixture.xtask(&["__gating", "/nonexistent/atomos-ignored"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors.contains("the ignored tests could not be read"),
        "{said:?}"
    );
    let ignored = fixture.directory.path().join("ignored");
    std::fs::write(&ignored, "running 2 tests\n").expect("written");
    let path = ignored.display().to_string();
    let said = fixture.xtask(&["__gating", &path], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors
            .contains("not a line of a test program's terse listing"),
        "{said:?}"
    );
    std::fs::write(&ignored, "b: test\n").expect("written");
    let gated = |arguments: &[&str], input: &[u8]| {
        Said::from(
            fixture
                .command(arguments)
                .current_dir(fixture.root())
                .stdin(input)
                .output()
                .expect("ran"),
        )
    };
    let said = gated(&["__gating", &path], b"a: test\nb: test\n");
    assert_eq!(
        (said.code, said.output.as_str()),
        (Some(0), "a\n"),
        "{said:?}"
    );
    let said = gated(&["__gating", "--ignored", &path], b"a: test\nb: test\n");
    assert_eq!(
        (said.code, said.output.as_str()),
        (Some(0), "b\n"),
        "{said:?}"
    );
    std::fs::write(&ignored, "b: test\n").expect("written");
    // A program whose every test is ignored has none a stage runs by name.
    let said = gated(&["__gating", &path], b"b: test\n");
    assert_eq!((said.code, said.output.as_str()), (Some(0), ""), "{said:?}");
    let said = gated(&["__gating", &path], b"a: test\n\xff: test\n");
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors
            .contains("the program's tests could not be read"),
        "{said:?}"
    );
}

/// The driver's `__gating --measurements`, the measurements stage's: the
/// ignored of the module `real_world`, and the tests the list names of the
/// target; one of those the program does not list as ignored refused,
/// naming it.
#[test]
fn the_driver_s_gating_names_the_measurements_stage_s_tests() {
    let fixture = Fixture::new(TOOLS);
    let ignored = fixture.directory.path().join("ignored");
    let path = ignored.display().to_string();
    let gated = |arguments: &[&str], input: &[u8]| {
        Said::from(
            fixture
                .command(arguments)
                .current_dir(fixture.root())
                .stdin(input)
                .output()
                .expect("ran"),
        )
    };
    std::fs::write(&ignored, "real_world::b: test\nc: test\n").expect("written");
    let said = gated(
        &[
            "__gating",
            "--measurements",
            "--package",
            "atomos-cli",
            "--test",
            "elsewhere",
            &path,
        ],
        b"a: test\nreal_world::b: test\nc: test\n",
    );
    assert_eq!(
        (said.code, said.output.as_str()),
        (Some(0), "real_world::b\n"),
        "{said:?}"
    );
    let said = gated(
        &[
            "__gating",
            "--measurements",
            "--package",
            "atomos-cli",
            "--test",
            "qemu",
            &path,
        ],
        b"a: test\nreal_world::b: test\nc: test\n",
    );
    assert_eq!((said.code, said.output.as_str()), (Some(1), ""), "{said:?}");
    assert!(said.errors.contains("pools::"), "{said:?}");
}

/// `cargo xtask __acceptance`, the effect stage's runner, in no run's
/// control groups, on a program that writes down what it was asked: with
/// `--ignored`, the program is asked for the ignored test it names and
/// keeps what it prints, and without it the test alone -- the measurements
/// stage's runs, and the effect stage's; each told the run's broker and
/// its account at it and the file it tells the case it ran in
/// (`atomos_testkit::case`), beside its log, and handed what the stage and
/// the driver placed for every test -- the run's records and directory, the
/// pinned programs, the tier and the measurement -- but no other variable
/// of the project's own, and what cargo tells a program of its crate's
/// package (REQ-CI-6121); how it came out written beside what it said, and
/// the most that ran at once answered. A command line out of its form, or a
/// list of tests that does not read, is refused with 3.
#[test]
fn a_measurement_is_run_with_ignored_and_an_acceptance_test_without() {
    let fixture = Fixture::new(TOOLS);
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    package_in(directory.path());
    let program = directory.path().join("qemu-0123");
    atomos_testkit::executable::write(
        &program,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" \"${}\" >\"$0.asked\"\n\
             printf '%s %s\\n' \"${{ATOMOS_MEMORY_BROKER:+broker}}\" \"$ATOMOS_MEMORY_ACCOUNT\" \
             >\"$0.told\"\n\
             printf '%s\\n' \"${}\" \"${}\" \"${}\" \"$ATOMOS_TIER\" \"${}\" \
             \"${{ATOMOS_BLESS:-withheld}}\" >\"$0.placed\"\n\
             printf '%s %s\\n' \"$CARGO_PKG_NAME\" \"$CARGO_MANIFEST_PATH\" >\"$0.cargo\"\n\
             echo 'test result: ok. 1 passed; 0 failed; 0 ignored;'\n",
            atomos_testkit::case::VARIABLE,
            atomos_testkit::oracle::ENVIRONMENT,
            atomos_testkit::evidence::RECORDS,
            atomos_testkit::driver_run::VARIABLE,
            atomos_testkit::measured::VARIABLE,
        ),
        0o755,
    );
    let place = |path: &std::path::Path| path.to_str().expect("a path in UTF-8").to_owned();
    let (memory, here, binary) = (
        place(&directory.path().join("memory.tsv")),
        place(directory.path()),
        place(&program),
    );
    // The runtime directory the broker's socket is made in: the kit's
    // directory (§5d rule 31), whose path is short wherever it lies. The
    // package stays where it is found by its real path.
    let runtime =
        atomos_testkit::shallow::directory("ci-listing").expect("a directory of the test's own");
    let asked = |ignored: &[&str]| {
        let mut arguments = vec![
            "__acceptance",
            &memory,
            "feature",
            "2",
            "-",
            &here,
            &binary,
            &here,
        ];
        arguments.extend(ignored);
        let said = Said::from(
            fixture
                .command(&arguments)
                .env("XDG_RUNTIME_DIR", runtime.path())
                .env(atomos_testkit::oracle::ENVIRONMENT, "/srv/oracles/cfb48654")
                .env(atomos_testkit::evidence::RECORDS, "/run/ci/1-2/qemu")
                .env(atomos_testkit::driver_run::VARIABLE, "/run/ci/1-2")
                .env("ATOMOS_TIER", "release")
                .env(atomos_testkit::measured::VARIABLE, "/run/ci/measured")
                .env("ATOMOS_BLESS", "1")
                .stdin(b"60\treal_world::asks\n")
                .output()
                .expect("ran"),
        );
        assert_eq!(
            (said.code, said.output.as_str()),
            (Some(0), "1\n"),
            "{said:?}"
        );
        let done = std::fs::read_to_string(directory.path().join("real_world::asks.done"))
            .expect("its end written");
        let fields: Vec<&str> = done.split_whitespace().collect();
        let shape = matches!(
            fields.as_slice(),
            ["0", _, "-", "0.000", spent, "kernel-peak", "-"] if spent.parse::<f64>().is_ok()
        );
        assert!(shape, "{done}");
        let log = std::fs::read_to_string(directory.path().join("real_world::asks.log"))
            .expect("what it said");
        assert!(log.contains("test result: ok."), "{log}");
        assert_eq!(
            std::fs::read_to_string(directory.path().join("qemu-0123.told"))
                .expect("what it was told"),
            "broker 0\n"
        );
        assert_eq!(
            std::fs::read_to_string(directory.path().join("qemu-0123.placed"))
                .expect("what was placed for it"),
            "/srv/oracles/cfb48654\n/run/ci/1-2/qemu\n/run/ci/1-2\nrelease\n/run/ci/measured\n\
             withheld\n"
        );
        assert_eq!(
            std::fs::read_to_string(directory.path().join("qemu-0123.cargo"))
                .expect("what cargo tells it"),
            format!("atomos-probe {}/Cargo.toml\n", directory.path().display())
        );
        std::fs::read_to_string(directory.path().join("qemu-0123.asked")).expect("its arguments")
    };
    let case = format!("{}/real_world::asks.case\n", directory.path().display());
    assert_eq!(
        asked(&["--ignored"]),
        format!("--exact\nreal_world::asks\n--ignored\n--nocapture\n--test-threads=1\n{case}")
    );
    assert_eq!(
        asked(&[]),
        format!("--exact\nreal_world::asks\n--test-threads=1\n{case}")
    );
}

/// A package of its own in `directory`, the crate whose tests an acceptance
/// run runs, which cargo says the members of.
fn package_in(directory: &std::path::Path) {
    std::fs::write(
        directory.join("Cargo.toml"),
        "[package]\nname = \"atomos-probe\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
         [workspace]\n",
    )
    .expect("written");
    std::fs::create_dir_all(directory.join("src")).expect("made");
    std::fs::write(directory.join("src/lib.rs"), "").expect("written");
}

/// A run's tree at `scope`, and test `test`'s group under `tests/` laid in
/// it as the kernel makes a group, with the file entering it writes: the
/// one module of control groups makes none. Its group under `builds/` is
/// the entry's to make.
fn test_groups(scope: &std::path::Path, test: &str) {
    std::fs::create_dir_all(scope.join("builds")).expect("made");
    let group = scope.join("tests").join(test);
    std::fs::create_dir_all(&group).expect("made");
    std::fs::write(group.join("cgroup.procs"), "").expect("laid");
}

/// `cargo xtask __control-groups enter`: the driver enters the test's groups
/// of a run's tree and becomes the program; one that cannot be run leaves
/// it there, saying why, with 127, and a test entered twice is refused
/// with 2, as its group is there already.
#[test]
fn a_test_is_born_in_its_group_by_the_driver_becoming_its_program() {
    let fixture = Fixture::new(TOOLS);
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let scope = directory.path().join("scope");
    test_groups(&scope, "a_test");
    let place = scope.to_str().expect("a path in UTF-8");
    let nowhere = directory.path().join("no-such-program");
    let nowhere = nowhere.to_str().expect("a path in UTF-8");
    let born = |arguments: &[&str]| Said::from(fixture.command(arguments).output().expect("ran"));
    let said = born(&[
        "__control-groups",
        "enter",
        place,
        "a_test",
        nowhere,
        "--exact",
    ]);
    assert_eq!(said.code, Some(127), "{said:?}");
    assert!(
        said.errors
            .contains("no-such-program --exact could not be started"),
        "{said:?}"
    );
    let procs = std::fs::read_to_string(scope.join("tests/a_test/cgroup.procs")).expect("entered");
    assert!(
        procs.trim_end().parse::<u32>().is_ok(),
        "the driver's own ID: {procs:?}"
    );
    assert!(scope.join("builds/a_test").is_dir());
    let said = born(&["__control-groups", "enter", place, "a_test", nowhere]);
    assert_eq!(said.code, Some(126), "{said:?}");
    assert!(said.errors.contains("is there already"), "{said:?}");
}

/// `cargo xtask __control-groups enter` hands the program it becomes the
/// variables the run set for the test whole: the file the test tells its
/// case in and the broker's, which a run of acceptance tests names beside
/// the test's group -- else a test that picks its case would be timed under
/// its bare name, against its other cases' runs.
#[test]
fn a_test_born_in_its_group_is_told_where_to_name_its_case() {
    let fixture = Fixture::new(TOOLS);
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let scope = directory.path().join("scope");
    test_groups(&scope, "a_test");
    let place = scope.to_str().expect("a path in UTF-8");
    let case = directory.path().join("a_test.case");
    let said = Said::from(
        fixture
            .command(&["__control-groups", "enter", place, "a_test", "/usr/bin/env"])
            .env(atomos_testkit::case::VARIABLE, &case)
            .env("ATOMOS_MEMORY_BROKER", "/run/broker")
            .output()
            .expect("ran"),
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    for told in [
        format!("{}={}", atomos_testkit::case::VARIABLE, case.display()),
        "ATOMOS_MEMORY_BROKER=/run/broker".to_owned(),
    ] {
        assert!(
            said.output.lines().any(|line| line == told),
            "{told} in {said:?}"
        );
    }
}

/// Verifies: REQ-CI-492. Technique: example (a stand-in that starts, one
/// that cannot be found). Oracle: systemd-run(1) -- the words it is asked
/// with, the caller's variables and standard input handed on.
///
/// `cargo xtask __control-groups scope`: the driver asks the user's service
/// manager for the run's scope by becoming `systemd-run` -- here a
/// stand-in on the path that says what it was asked and with which of the
/// caller's variables -- which starts the driver in it to lay the run, its
/// standard input handed on; one that cannot be started is said, with 1.
#[test]
fn a_run_s_scope_is_asked_for_by_the_driver_becoming_systemd_run() {
    let fixture = Fixture::new(TOOLS);
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let stand_in = directory.path().join("systemd-run");
    atomos_testkit::executable::write(
        &stand_in,
        "#!/bin/sh\nprintf '%s\\n' \"$*\" \"broker=$ATOMOS_MEMORY_BROKER\"\nexec cat\n",
        0o755,
    );
    let path = format!(
        "{}:{}",
        directory.path().display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let asked = |path: &str| {
        Said::from(
            fixture
                .command(&[
                    "__control-groups",
                    "scope",
                    "atomos-acceptance-7-1",
                    "64",
                    "memory.tsv",
                    "commit",
                    "3",
                    "dir",
                    "bin",
                    "out",
                ])
                .env("PATH", path)
                .env("ATOMOS_MEMORY_BROKER", "/run/broker")
                .stdin(&b"60\ta\n"[..])
                .output()
                .expect("ran"),
        )
    };
    let said = asked(&path);
    assert_eq!(said.code, Some(0), "{said:?}");
    let mut lines = said.output.lines();
    let words = lines.next().expect("what systemd-run was asked");
    assert!(
        words.starts_with(
            "--user --scope --slice-inherit --quiet --collect --property=Delegate=yes \
             --unit=atomos-acceptance-7-1.scope --property=CPUWeight=300 -- "
        ) && words.ends_with(" __control-groups laid 64 memory.tsv commit 3 dir bin out"),
        "{said:?}"
    );
    assert_eq!(lines.next(), Some("broker=/run/broker"), "{said:?}");
    assert_eq!(lines.next(), Some("60\ta"), "the tests handed on: {said:?}");
    let nowhere = directory.path().join("nowhere");
    let said = asked(nowhere.to_str().expect("a path in UTF-8"));
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("could not be started"), "{said:?}");
}

/// `cargo xtask __acceptance` refuses a command line out of its form with
/// 3; a list of tests that does not read, a history of what the tests held
/// that cannot be read, and results that cannot be written, are said, with
/// 1.
#[test]
fn an_acceptance_run_asked_out_of_its_form_runs_nothing() {
    let fixture = Fixture::new(TOOLS);
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    package_in(directory.path());
    let here = directory
        .path()
        .to_str()
        .expect("a path in UTF-8")
        .to_owned();
    let memory = format!("{here}/memory.tsv");
    let binary = format!("{here}/nothing");
    // The whole form, its jobs at 2; the room is the run's own to read.
    let whole = |jobs: &str, memory: &str| -> Vec<String> {
        [
            "__acceptance",
            memory,
            "feature",
            jobs,
            "-",
            &here,
            &binary,
            &here,
        ]
        .map(str::to_owned)
        .to_vec()
    };
    let asked = |arguments: &[String], input: &[u8]| {
        let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
        Said::from(
            fixture
                .command(&arguments)
                .stdin(input)
                .output()
                .expect("ran"),
        )
    };
    for (arguments, input) in [
        (
            vec!["__acceptance".to_owned(), memory.clone()],
            &b"60\ta\n"[..],
        ),
        (whole("two", &memory), &b"60\ta\n"[..]),
        // A room given is no part of the form: the run reads its own
        // (roadmap M0.493).
        (
            [whole("2", &memory), vec!["--room=8192".to_owned()]].concat(),
            &b"60\ta\n"[..],
        ),
    ] {
        let said = asked(&arguments, input);
        assert_eq!(said.code, Some(3), "{arguments:?}: {said:?}");
        assert!(
            said.errors.starts_with("cargo xtask: ")
                && said
                    .errors
                    .contains("Try 'cargo xtask __acceptance --help' for more information."),
            "{said:?}"
        );
    }
    // A list of tests that does not read is no command line: it fails.
    for input in [&b"sixty\ta\n"[..], &b"60\t\n"[..]] {
        let said = asked(&whole("2", &memory), input);
        assert_eq!(said.code, Some(1), "{said:?}");
        assert!(
            said.errors
                .contains("__acceptance reads each test's deadline in seconds and its name"),
            "{said:?}"
        );
    }
    // A history that cannot be read is said, and nothing runs.
    let said = asked(&whole("2", &here), b"60\ta\n");
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("could not be read"), "{said:?}");
    // A run whose results cannot be written fails, saying where.
    std::fs::write(&memory, "").expect("an empty history");
    let mut unwritable = whole("2", &memory);
    let gone = format!("{here}/gone");
    *unwritable.last_mut().expect("its results") = gone.clone();
    let said = asked(&unwritable, b"60\ta\n");
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors.contains(&format!(
            "how a came out could not be written to {gone}/a.log"
        )),
        "{said:?}"
    );
}
