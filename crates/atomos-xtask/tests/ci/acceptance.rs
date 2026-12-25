// SPDX-License-Identifier: Apache-2.0

//! Which tests a stage runs of a test program, and the effect stage's
//! runner end to end: a listing read less what it ignores, the driver's
//! `gating` refusing what is no listing, `cargo xtask acceptance` with and
//! without `--ignored`, a test born in its control group, and the order
//! the acceptance tests start in.

use std::fmt::Write as _;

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

    // The measurements stage's: the ignored of the module `real_world`,
    // and a module that holds none refused rather than a run of none.
    let said = tests_to_run(&program, &["--ignored", "--module", "real_world"]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(said.output, "real_world::asks_the_real_quad9\n", "{said:?}");
    let said = tests_to_run(&program, &["--ignored", "--module", "renamed"]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert_eq!(said.output, "", "{said:?}");

    // Whichever listing fails, or whatever the driver cannot read, the
    // function fails, and its caller runs nothing.
    for fault in ["ignored-fails", "whole-fails", "garbled"] {
        let marker = directory.path().join(format!("qemu-0123.{fault}"));
        std::fs::write(&marker, "").expect("written");
        for asked in [
            &[][..],
            &["--ignored"],
            &["--ignored", "--module", "real_world"],
        ] {
            let said = tests_to_run(&program, asked);
            assert_eq!(said.code, Some(1), "{fault} {asked:?}: {said:?}");
        }
        std::fs::remove_file(&marker).expect("removed");
    }
}

/// The driver's `gating` read as it is misused, and a listing it cannot
/// read refused: no list of tests from what is no program's listing.
#[test]
fn the_driver_s_gating_refuses_what_is_no_listing() {
    let fixture = Fixture::new(TOOLS);
    for arguments in [
        &["gating"][..],
        &["gating", "--ignored"],
        &["gating", "-x", "y", "z"],
        &["gating", "--ignored", "--module"],
        &["gating", "--ignored", "--module", "real_world"],
        &["gating", "--module", "real_world", "ignored"],
        &["gating", "--ignored", "--module", "--x", "ignored"],
        &["gating", "--ignored", "--module", "real_world", "--x"],
    ] {
        let said = fixture.xtask(arguments, &[]);
        assert_eq!(said.code, Some(3), "{arguments:?}: {said:?}");
        assert!(
            said.errors
                .contains("gating [--ignored [--module <module>]] <ignored>"),
            "{said:?}"
        );
    }
    let said = fixture.xtask(&["gating", "/nonexistent/atomos-ignored"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors.contains("the ignored tests could not be read"),
        "{said:?}"
    );
    let ignored = fixture.directory.path().join("ignored");
    std::fs::write(&ignored, "running 2 tests\n").expect("written");
    let path = ignored.display().to_string();
    let said = fixture.xtask(&["gating", &path], &[]);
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
    let said = gated(&["gating", &path], b"a: test\nb: test\n");
    assert_eq!(
        (said.code, said.output.as_str()),
        (Some(0), "a\n"),
        "{said:?}"
    );
    let said = gated(&["gating", "--ignored", &path], b"a: test\nb: test\n");
    assert_eq!(
        (said.code, said.output.as_str()),
        (Some(0), "b\n"),
        "{said:?}"
    );
    // The ignored of a module alone; a module that holds none refused,
    // naming it.
    std::fs::write(&ignored, "m::b: test\nc: test\n").expect("written");
    let said = gated(
        &["gating", "--ignored", "--module", "m", &path],
        b"a: test\nm::b: test\nc: test\n",
    );
    assert_eq!(
        (said.code, said.output.as_str()),
        (Some(0), "m::b\n"),
        "{said:?}"
    );
    let said = gated(
        &["gating", "--ignored", "--module", "gone", &path],
        b"a: test\nm::b: test\nc: test\n",
    );
    assert_eq!((said.code, said.output.as_str()), (Some(1), ""), "{said:?}");
    assert!(
        said.errors
            .contains("no test of the module gone is among those asked for"),
        "{said:?}"
    );
    std::fs::write(&ignored, "b: test\n").expect("written");
    // A program whose every test is ignored has none a stage runs by name.
    let said = gated(&["gating", &path], b"b: test\n");
    assert_eq!((said.code, said.output.as_str()), (Some(0), ""), "{said:?}");
    let said = gated(&["gating", &path], b"a: test\n\xff: test\n");
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors
            .contains("the program's tests could not be read"),
        "{said:?}"
    );
}

/// `cargo xtask acceptance`, the effect stage's runner, in no run's
/// control groups, on a program that writes down what it was asked: with
/// `--ignored`, the program is asked for the ignored test it names and
/// keeps what it prints, and without it the test alone -- the measurements
/// stage's runs, and the effect stage's; each told the run's broker and
/// its account at it and the file it tells the case it ran in
/// (`atomos_testkit::case`), beside its log, how it came out written beside
/// what it said, and the most that ran at once answered. A command line out
/// of its form, or a list of tests that does not read, is refused with 3.
#[test]
fn a_measurement_is_run_with_ignored_and_an_acceptance_test_without() {
    let fixture = Fixture::new(TOOLS);
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let program = directory.path().join("qemu-0123");
    atomos_testkit::executable::write(
        &program,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" \"${}\" >\"$0.asked\"\n\
             printf '%s %s\\n' \"${{ATOMOS_MEMORY_BROKER:+broker}}\" \"$ATOMOS_MEMORY_ACCOUNT\" \
             >\"$0.told\"\n\
             echo 'test result: ok. 1 passed; 0 failed; 0 ignored;'\n",
            atomos_testkit::case::VARIABLE
        ),
        0o755,
    );
    let place = |path: &std::path::Path| path.to_str().expect("a path in UTF-8").to_owned();
    let (memory, here, binary) = (
        place(&directory.path().join("memory.tsv")),
        place(directory.path()),
        place(&program),
    );
    let asked = |ignored: &[&str]| {
        let mut arguments = vec![
            "acceptance",
            &memory,
            "feature",
            "2",
            "8192",
            "-",
            &here,
            &binary,
            &here,
        ];
        arguments.extend(ignored);
        let said = Said::from(
            fixture
                .command(&arguments)
                .env("XDG_RUNTIME_DIR", directory.path())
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
        assert!(
            matches!(fields.as_slice(), ["0", _, "-", "0.000"]),
            "{done}"
        );
        let log = std::fs::read_to_string(directory.path().join("real_world::asks.log"))
            .expect("what it said");
        assert!(log.contains("test result: ok."), "{log}");
        assert_eq!(
            std::fs::read_to_string(directory.path().join("qemu-0123.told"))
                .expect("what it was told"),
            "broker 0\n"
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

/// `cargo xtask control-groups exec`: the driver enters the test's groups
/// of a run's tree and becomes the program; one that cannot be run leaves
/// it there, saying why, with 127, and a test entered twice is refused
/// with 2, as its group is there already.
#[test]
fn a_test_is_born_in_its_group_by_the_driver_becoming_its_program() {
    let fixture = Fixture::new(TOOLS);
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let scope = directory.path().join("scope");
    for group in ["tests", "builds"] {
        std::fs::create_dir_all(scope.join(group)).expect("made");
    }
    let place = scope.to_str().expect("a path in UTF-8");
    let nowhere = directory.path().join("no-such-program");
    let nowhere = nowhere.to_str().expect("a path in UTF-8");
    let born = |arguments: &[&str]| Said::from(fixture.command(arguments).output().expect("ran"));
    let said = born(&[
        "control-groups",
        "exec",
        place,
        "a_test",
        "--",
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
    let said = born(&["control-groups", "exec", place, "a_test", "--", nowhere]);
    assert_eq!(said.code, Some(2), "{said:?}");
    assert!(said.errors.contains("could not be made"), "{said:?}");
}

/// `cargo xtask acceptance` refuses a command line out of its form, and a
/// list of tests that does not read, with 3; a history of what the tests
/// held that cannot be read, and results that cannot be written, are said,
/// with 1.
#[test]
fn an_acceptance_run_asked_out_of_its_form_runs_nothing() {
    let fixture = Fixture::new(TOOLS);
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let here = directory
        .path()
        .to_str()
        .expect("a path in UTF-8")
        .to_owned();
    let memory = format!("{here}/memory.tsv");
    let binary = format!("{here}/nothing");
    // The whole form, its jobs at 2 in a room of 8 GiB.
    let whole = |jobs: &str, room: &str, memory: &str| -> Vec<String> {
        [
            "acceptance",
            memory,
            "feature",
            jobs,
            room,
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
            vec!["acceptance".to_owned(), memory.clone()],
            &b"60\ta\n"[..],
        ),
        (whole("two", "8192", &memory), &b"60\ta\n"[..]),
        (whole("2", "much", &memory), &b"60\ta\n"[..]),
        // A cap on how many run at once is no leave to leave the memory
        // uncounted: the room is always one (review of guestmemory, 2).
        (whole("2", "-", &memory), &b"60\ta\n"[..]),
        (whole("2", "8192", &memory), &b"sixty\ta\n"[..]),
        (whole("2", "8192", &memory), &b"60\t\n"[..]),
    ] {
        let said = asked(&arguments, input);
        assert_eq!(said.code, Some(3), "{arguments:?}: {said:?}");
        assert!(
            said.errors.contains("acceptance takes <memory>"),
            "{said:?}"
        );
    }
    // A history that cannot be read is said, and nothing runs.
    let said = asked(&whole("2", "8192", &here), b"60\ta\n");
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("could not be read"), "{said:?}");
    // A run whose results cannot be written fails, saying where.
    std::fs::write(&memory, "").expect("an empty history");
    let mut unwritable = whole("2", "8192", &memory);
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

/// The order the effect stage starts its acceptance tests in, by the awk of
/// `acceptance_tests` in the repository's own `ci/legacy.sh`: a test that
/// named the case it ran is kept as `<test>[<case>]`, and placed by the
/// runs of every case of it, as the driver's deadline draws from them
/// (`atomos_ci::history::without_case`), never by another test's.
///
/// Verifies: REQ-CI-777. Technique: partition. Oracle: specification.
#[test]
fn a_test_is_ordered_by_the_runs_of_every_case_it_ran() {
    let script =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/legacy.sh"))
            .expect("ci/legacy.sh read");
    let opening = "| awk -F '\\t' -v tier=\"$KEPT\" '\n";
    let start = script
        .find(opening)
        .expect("acceptance_tests orders its tests by awk")
        + opening.len();
    let order = &script[start..start + script[start..].find('\'').expect("its end")];
    let runs = [
        ("t", 100.0),
        ("t[v1]", 200.0),
        ("t[v2]", 300.0),
        ("u[v1]", 900.0),
        ("tt[v1]", 900.0),
        ("t[]", 900.0),
        ("t[v1]x", 900.0),
    ];
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let history = directory.path().join("acceptance.tsv");
    std::fs::write(
        &history,
        runs.iter()
            .fold(String::new(), |mut rows, (name, seconds)| {
                let _ = writeln!(rows, "1\tfeature\tc\t{seconds}\tok\t{name}");
                rows
            }),
    )
    .expect("written");
    let said: Said = Run::new("awk")
        .args(["-F", "\t", "-v", "tier=feature", order])
        .args([&history])
        .args(["-"])
        .stdin(b"t\nu\nw\n".to_vec())
        .timeout(Timeout::Start)
        .output()
        .expect("awk ran")
        .into();
    assert_eq!(said.code, Some(0), "{said:?}");
    // Each test's median by the driver's own reading of a name, a test not
    // timed yet before all.
    let median = |test: &str| {
        let mut taken: Vec<f64> = runs
            .iter()
            .filter(|(name, _)| {
                atomos_ci::history::without_case(name.as_bytes()) == test.as_bytes()
            })
            .map(|(_, seconds)| *seconds)
            .collect();
        taken.sort_by(f64::total_cmp);
        taken
            .get(taken.len() / 2)
            .map_or_else(|| "1000000000".to_owned(), ToString::to_string)
    };
    assert_eq!(
        said.output,
        format!(
            "{}\tt\n{}\tu\n{}\tw\n",
            median("t"),
            median("u"),
            median("w")
        )
    );
    assert_eq!(said.output, "200\tt\n900\tu\n1000000000\tw\n");
}
