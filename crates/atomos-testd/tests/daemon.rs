// SPDX-License-Identifier: Apache-2.0

//! The daemon's own run, off a machine: a claims file it cannot read is
//! said and fails, as one with a line that is no claim does, and one with
//! no claims is answered by a summary of nothing -- with no prober's world
//! handed to it, no breaking run asked for and no line to whoever runs the
//! machine, it ends there. And its verb that marks the clock unsynchronised
//! refuses an argument before it asks the kernel anything: no test marks
//! the clock it runs on. Run as the prober runs it to read a page beside
//! curl, `ask-page`, it says why a request it was handed is none; asked
//! to call the map service, `ask-map`, it says its usage before it opens
//! anything.

use atomos_testkit::run::Run;

#[test]
fn claims_it_cannot_read_are_said_and_the_run_fails() {
    // Those it is told, and with none told the build's, which a machine
    // that is no test image's -- this one -- does not have.
    for (arguments, path) in [
        (
            &["/nonexistent/expectations"][..],
            "/nonexistent/expectations",
        ),
        (&[], "/usr/lib/atomos/expectations"),
    ] {
        let out = Run::new(env!("CARGO_BIN_EXE_atomos-testd"))
            .args(arguments)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(!out.status.success(), "{out:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            format!("TESTD nothing {path} could not be read\n")
        );
    }
}

#[test]
fn a_line_of_the_claims_that_is_none_is_said_failed_and_the_run_fails() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-testd-daemon-")
        .tempdir()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let claims = temporary.path().join("expectations");
    std::fs::write(&claims, "broken\n")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-testd"))
        .args([&claims])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(!out.status.success(), "{out:?}");
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        said.lines()
            .any(|line| line.starts_with("TESTD failed <line 1>\t")),
        "{said}"
    );
    assert!(
        said.lines()
            .any(|line| line
                == "TESTD summary 0 answered, 1 failed, 0 elsewhere, 0 unbuilt, 0 unjudged"),
        "{said}"
    );
}

#[test]
fn no_claims_are_answered_by_a_summary_of_nothing_and_the_run_holds() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-testd-daemon-")
        .tempdir()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let claims = temporary.path().join("expectations");
    std::fs::write(&claims, "").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-testd"))
        .args([&claims])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(out.status.success(), "{out:?}");
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        said.lines()
            .any(|line| line
                == "TESTD summary 0 answered, 0 failed, 0 elsewhere, 0 unbuilt, 0 unjudged"),
        "{said}"
    );
    // What it read of the early bound of tasks, before the round: a
    // reading, or why there is none where no manager answers it.
    assert!(
        said.lines()
            .next()
            .is_some_and(|line| line.starts_with(atomos_test_world::early::PREFIX)),
        "{said}"
    );
    assert!(
        said.lines().all(|line| !line.starts_with("TESTD failed")),
        "{said}"
    );
}

#[test]
fn the_mark_of_the_clock_takes_no_argument_and_asks_the_kernel_nothing_with_one() {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-testd"))
        .args(["mark-unsynchronised", "now"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(!out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "mark-unsynchronised: usage: mark-unsynchronised\n"
    );
}

#[test]
fn the_steerer_asked_ahead_takes_its_seconds_and_says_the_usage_without_them() {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-testd"))
        .args(["steer-ahead"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(!out.status.success(), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "steer-ahead: usage: steer-ahead <seconds>\n"
    );
}

#[test]
fn a_page_it_is_handed_no_request_for_is_said_and_the_run_fails() {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-testd"))
        .args(["ask-page", "10.0.0.1"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(!out.status.success(), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "ask-page: [\"10.0.0.1\"] are no address, port, page, method and seconds\n"
    );
}

#[test]
fn the_map_service_asked_without_a_socket_and_a_file_says_the_usage() {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-testd"))
        .args(["ask-map"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(!out.status.success(), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "ask-map: usage: ask-map <socket> <file>\n"
    );
}
