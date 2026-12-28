// SPDX-License-Identifier: Apache-2.0

//! The tests a stage runs of a test program, end to end: what its listing
//! names less what it ignores, the measurements stage's ignored alone, a
//! listing the driver's `gating` cannot read refused, and the one
//! acceptance test of `ci/legacy.sh` run with `--ignored` or without.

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

/// The driver's `__gating` read as it is misused, and a listing it cannot
/// read refused: no list of tests from what is no program's listing.
#[test]
fn the_driver_s_gating_refuses_what_is_no_listing() {
    let fixture = Fixture::new(TOOLS);
    // Read as GNU's getopt_long reads it: `--module --x` names the module
    // `--x`, so only what the reader refuses is here.
    for arguments in [
        &["__gating"][..],
        &["__gating", "--ignored"],
        &["__gating", "-x", "y", "z"],
        &["__gating", "--ignored", "--module"],
        &["__gating", "--ignored", "--module", "real_world"],
        &["__gating", "--module", "real_world", "ignored"],
        &["__gating", "--ignored", "--module", "real_world", "--x"],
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
    // The ignored of a module alone; a module that holds none refused,
    // naming it.
    std::fs::write(&ignored, "m::b: test\nc: test\n").expect("written");
    let said = gated(
        &["__gating", "--ignored", "--module", "m", &path],
        b"a: test\nm::b: test\nc: test\n",
    );
    assert_eq!(
        (said.code, said.output.as_str()),
        (Some(0), "m::b\n"),
        "{said:?}"
    );
    let said = gated(
        &["__gating", "--ignored", "--module", "gone", &path],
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

/// The one acceptance test `ONE_ACCEPTANCE_TEST` of the repository's own
/// `ci/legacy.sh` runs, in no run's control groups, on a program that writes down what it was
/// asked: with `--ignored` handed as its seventh argument, the program is
/// asked for the ignored test it names and keeps what it prints, and
/// without it the test alone -- the measurements stage's runs, and the
/// effect stage's; and either way it is named the file it tells the case
/// it ran in (`atomos_testkit::case`), beside its log.
#[test]
fn a_measurement_is_run_with_ignored_and_an_acceptance_test_without() {
    let script =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/legacy.sh"))
            .expect("ci/legacy.sh read");
    let start = script
        .find("\nONE_ACCEPTANCE_TEST='")
        .expect("ci/legacy.sh defines ONE_ACCEPTANCE_TEST")
        + "\nONE_ACCEPTANCE_TEST='".len();
    let one = &script[start..start + script[start..].find('\'').expect("its end")];
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let program = directory.path().join("qemu-0123");
    atomos_testkit::executable::write(
        &program,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" \"${}\" >\"$0.asked\"\necho 'test result: ok. 1 \
             passed; 0 failed; 0 ignored;'\n",
            atomos_testkit::case::VARIABLE
        ),
        0o755,
    );
    let asked = |ignored: &[&str]| {
        let said: Said = Run::new("bash")
            .args(["-c", one, "_"])
            .args([directory.path()])
            .args([&program])
            .args(["real_world::asks"])
            .args([directory.path()])
            .args(["", "60"])
            .args(ignored)
            .timeout(Timeout::Start)
            .output()
            .expect("bash ran")
            .into();
        assert_eq!(said.code, Some(0), "{said:?}");
        let done = std::fs::read_to_string(directory.path().join("real_world::asks.done"))
            .expect("its end written");
        assert!(done.starts_with("0 "), "{done}");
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
    assert_eq!(
        asked(&[""]),
        format!("--exact\nreal_world::asks\n--test-threads=1\n{case}")
    );
}
