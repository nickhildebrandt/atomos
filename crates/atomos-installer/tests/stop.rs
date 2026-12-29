// SPDX-License-Identifier: Apache-2.0

//! An installation stopped by `SIGTERM`, as systemd stops its service: a
//! program of its own, on its one thread -- the stop is blocked first of
//! all, while a program is its one thread, and libtest runs each test on a
//! thread of its own, whose main thread would take a signal sent to the
//! process by its default action. The stop or the installation ends the
//! process, so each case runs again in a child process of its own, which
//! it ends.

use std::process::ExitCode;

use atomos_installer::installation::stop::{AtItsStop, STATUS, Stop};
use atomos_syscall_process::process::{Signal, kill_process};
use atomos_test_harness::{Threads, Trial};
use atomos_testkit::timeout::Timeout;

/// What tells a case it is its own child, by the case's name.
const CHILD: &str = "ATOMOS_INSTALLER_STOP_CHILD";

/// The case of a stop.
const STOPPED: &str = "a_stop_ends_the_installation_at_once_and_says_how_far_it_came";

/// The case of an installation's end.
const ENDED: &str = "an_installation_that_ends_ends_the_process_with_its_status";

/// The status the child's installation ends with, where nothing stops it.
const ITS_OWN: i32 = 7;

fn main() -> ExitCode {
    if let Some(case) = std::env::var_os(CHILD) {
        // The child: its case alone, on this, the program's one thread,
        // which ends the process.
        child(&case.to_string_lossy());
    }
    let cases = vec![
        Trial::test(STOPPED, || {
            a_stop_ends_the_installation_at_once_and_says_how_far_it_came();
            Ok(())
        }),
        Trial::test(ENDED, || {
            an_installation_that_ends_ends_the_process_with_its_status();
            Ok(())
        }),
    ];
    // Every case on this, the program's one thread (the module's reason).
    atomos_test_harness::main(Threads::Main, |_| cases)
}

/// The case `case` run again in a child process of its own: its status and
/// its standard error.
fn run(case: &str) -> (Option<i32>, String) {
    let run = atomos_testkit::run::Run::new(std::env::current_exe().expect("the test binary"))
        .env(CHILD, case)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (
        run.status.code(),
        String::from_utf8_lossy(&run.stderr).into_owned(),
    )
}

/// Requirement: roadmap M8.50 (the setupconsent review, finding 2) -- a
/// stop ends an installation at once, wherever it is, as a power cut
/// would, says how far it came as its front end said it last, and ends as
/// a failure. Technique: state-transition, the stop sent to the process as
/// systemd sends it, while the installation's thread waits. Oracle:
/// signalfd(2) and `pid_namespaces(7)` -- the signal read from the
/// descriptor, never acted on by its default action -- and the process's
/// status and last words.
fn a_stop_ends_the_installation_at_once_and_says_how_far_it_came() {
    let (status, said) = run(STOPPED);
    assert_eq!(status, Some(STATUS), "{said}");
    assert!(
        said.ends_with("error: stopped while it wrote over /dev/sdb\n"),
        "{said}"
    );
    // Said once, by the stop alone: the installation's own end never came.
    assert_eq!(said.matches("stopped while").count(), 1, "{said}");
}

/// Requirement: the end of an installation nothing stopped is the end of
/// the process, with the installation's own status, though the stop is
/// still waited for. Technique: state-transition, the installation's end
/// before any stop. Oracle: the process's status, and no stop said.
fn an_installation_that_ends_ends_the_process_with_its_status() {
    let (status, said) = run(ENDED);
    assert_eq!(status, Some(ITS_OWN), "{said}");
    assert!(!said.contains("stopped"), "{said}");
}

/// The child of `case`: the stop blocked first of all, and the
/// installation run beside the wait for it. In the case of a stop, the
/// installation changes its words, sends the stop and waits -- for longer
/// than any stop takes, which the stop never lets it reach.
#[expect(
    clippy::disallowed_methods,
    reason = "the child is a program of its own: its entry makes the process's one display, whose standard error the case reads (CONTRIBUTING.md §6b, ci/owners.tsv)"
)]
fn child(case: &str) -> ! {
    let stop = Stop::blocked().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let at_its_stop = AtItsStop::new("stopped before it wrote anything".to_owned());
    let installing = at_its_stop.clone();
    let stopped = case == STOPPED;
    let Err(unheard) = stop.heard_while(
        &at_its_stop,
        &atomos_output::Output::new(false),
        move || {
            if !stopped {
                return ITS_OWN;
            }
            installing.now("stopped while it wrote over /dev/sdb".to_owned());
            let us = atomos_syscall::process::getpid().expect("our ID");
            kill_process(us, Signal::TERM).expect("the stop sent");
            let (_kept, never) = std::sync::mpsc::channel::<()>();
            let waited = never.recv_timeout(Timeout::Answer.duration());
            panic!("the stop did not end the process: {waited:?}");
        },
    );
    panic!("{}", atomos_error::said(&unheard));
}
