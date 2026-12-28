// SPDX-License-Identifier: Apache-2.0

//! An installation stopped by `SIGTERM`, as systemd stops its service: a
//! program of its own, on its one thread -- the stop is blocked first of
//! all, while a program is its one thread, and libtest runs each test on a
//! thread of its own, whose main thread would take a signal sent to the
//! process by its default action. The stop ends the process, so the case
//! runs again in a child process of its own, which it ends.

use std::process::ExitCode;

use atomos_installer::installation::stop::{AtItsStop, STATUS, Stop};
use atomos_syscall_process::process::{Signal, kill_process};
use atomos_test_harness::{Threads, Trial};
use atomos_testkit::timeout::Timeout;

/// What tells the case it is its own child.
const CHILD: &str = "ATOMOS_INSTALLER_STOP_CHILD";

/// The case's name, which its child is run by.
const CASE: &str = "a_stop_ends_the_installation_at_once_and_says_how_far_it_came";

fn main() -> ExitCode {
    let cases = vec![Trial::test(CASE, || {
        a_stop_ends_the_installation_at_once_and_says_how_far_it_came();
        Ok(())
    })];
    // Every case on this, the program's one thread (the module's reason).
    atomos_test_harness::main(Threads::Main, |_| cases)
}

/// Requirement: roadmap M8.50 (the setupconsent review, finding 2) -- a
/// stop ends an installation at once, wherever it is, as a power cut
/// would, says how far it came as its front end said it last, and ends as
/// a failure. Technique: state-transition, the stop sent to the process as
/// systemd sends it, while its main thread waits. Oracle: signalfd(2) and
/// `pid_namespaces(7)` -- the signal read from the descriptor, never acted
/// on by its default action -- and the process's status and last words.
fn a_stop_ends_the_installation_at_once_and_says_how_far_it_came() {
    if std::env::var_os(CHILD).is_some() {
        stopped();
    }
    let run = atomos_testkit::run::Run::new(std::env::current_exe().expect("the test binary"))
        .args(["--exact", CASE, "--nocapture"])
        .env(CHILD, "1")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&run.stderr);
    assert_eq!(run.status.code(), Some(STATUS), "{run:?}");
    assert!(
        said.ends_with("error: stopped while it wrote over /dev/sdb\n"),
        "{said}"
    );
    // Said once, by the stop alone: the case's own end never came.
    assert_eq!(said.matches("stopped while").count(), 1, "{said}");
}

/// The child: the stop blocked first of all, heard beside the main thread,
/// the front end's words changed as it goes on, and the stop sent while the
/// main thread waits -- for longer than any stop takes, which the stop
/// never lets it reach.
fn stopped() {
    let stop = Stop::blocked().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let at_its_stop = AtItsStop::new("stopped before it wrote anything".to_owned());
    stop.heard_beside(at_its_stop.clone(), atomos_output::Output::new(false))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    at_its_stop.now("stopped while it wrote over /dev/sdb".to_owned());
    let us = atomos_syscall::process::getpid().expect("our ID");
    kill_process(us, Signal::TERM).expect("the stop sent");
    let (_kept, never) = std::sync::mpsc::channel::<()>();
    let waited = never.recv_timeout(Timeout::Answer.duration());
    panic!("the stop did not end the process: {waited:?}");
}
