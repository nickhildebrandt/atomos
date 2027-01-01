// SPDX-License-Identifier: Apache-2.0

//! The daemon's own run, `atomos-testd verify [CLAIMS]`, off a machine: a
//! claims file it cannot read is said and fails, as one with a line that is
//! no claim does, and one with no claims is answered by a summary of
//! nothing -- with no prober's world handed to it, no breaking run asked
//! for and no line to whoever runs the machine, it ends there. And its verb
//! that marks the clock unsynchronised refuses an argument before it asks
//! the kernel anything: no test marks the clock it runs on. Run as the
//! prober runs it to read a page beside curl, `ask-page`, it says why a
//! request it was handed is none. Asked to name an account, `account`, it
//! refuses a word that is no user ID before it asks the user database.

use atomos_testkit::run::Run;

#[test]
fn claims_it_cannot_read_are_said_and_the_run_fails() {
    // Those it is told, and with none told the build's, which a machine
    // that is no test image's -- this one -- does not have.
    for (arguments, path) in [
        (
            &["verify", "/nonexistent/expectations"][..],
            "/nonexistent/expectations",
        ),
        (&["verify"], "/usr/lib/atomos/expectations"),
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
        .args([std::ffi::OsStr::new("verify"), claims.as_os_str()])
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
        .args([std::ffi::OsStr::new("verify"), claims.as_os_str()])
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
    let testd = env!("CARGO_BIN_EXE_atomos-testd");
    let out = Run::new(testd)
        .args(["mark-unsynchronised", "now"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        format!(
            "{testd}: extra operand 'now'\nTry '{testd} mark-unsynchronised --help' for more \
             information.\n"
        )
    );
}

#[test]
fn the_steerer_asked_ahead_takes_its_seconds_and_is_refused_without_them() {
    let testd = env!("CARGO_BIN_EXE_atomos-testd");
    let out = Run::new(testd)
        .args(["steer-ahead"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        format!(
            "{testd}: missing seconds operand\nTry '{testd} steer-ahead --help' for more \
             information.\n"
        )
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
fn an_account_asked_by_a_word_that_is_no_user_id_is_refused_before_the_database_is_asked() {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-testd"))
        .args(["account", "ada"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(!out.status.success(), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "account: \"ada\" is no user ID\n"
    );
}
