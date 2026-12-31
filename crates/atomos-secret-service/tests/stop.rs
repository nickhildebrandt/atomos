// SPDX-License-Identifier: Apache-2.0

//! The provider stopped by `SIGTERM`, as the person's service manager stops
//! it at the session's end: a program of its own, on its one thread -- the
//! stop signals' source is made only in a process of one thread (decision
//! 0149) -- whose provider runs in a child of it, the test program run
//! again, as the test's session bus runs on a thread of the parent.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_event_loop::Signals;
use atomos_journal::message::secret_service::{SECRET_SERVICE_ENDED, SECRET_SERVICE_SERVING};
use atomos_journal::notify::Told;
use atomos_journal::{Priority, Recording};
use atomos_secret_service::program::{Places, serve};
use atomos_syscall_process::process::{Signal, kill_process};
use atomos_test_harness::{Threads, Trial};
use atomos_testkit::bus::Bus;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The case's name, as the child is asked to run it.
const CASE: &str = "a_stop_signal_ends_the_provider_in_order_and_is_said";

/// Set in the child, the test program run again: the session bus's
/// address.
const BUS: &str = "ATOMOS_SECRET_SERVICE_STOP_BUS";

/// Set in the child beside [`BUS`]: the provider's directory.
const DIRECTORY: &str = "ATOMOS_SECRET_SERVICE_STOP_DIRECTORY";

fn main() -> ExitCode {
    let cases = vec![Trial::test(CASE, || {
        a_stop_signal_ends_the_provider_in_order_and_is_said();
        Ok(())
    })];
    // Every case on this, the program's one thread (the module's reason).
    atomos_test_harness::main(Threads::Main, |_| cases)
}

/// Verifies: REQ-SERVING-6. Technique: state-transition. Oracle:
/// `sd_notify(3)`'s `READY=1` and `STOPPING=1`.
///
/// `SIGTERM` -- the service manager's stop -- pending as the provider
/// starts: it serves, says so, and ends at its first dispatch, the manager
/// told it is ready and then that it stops, the signal said, and its
/// status 0 -- the stop asked, nothing failed.
fn a_stop_signal_ends_the_provider_in_order_and_is_said() {
    if let (Some(bus), Some(directory)) = (std::env::var_os(BUS), std::env::var_os(DIRECTORY)) {
        stopped(&bus.to_string_lossy(), &PathBuf::from(directory));
        return;
    }
    let bus = Bus::start("secrets-stop");
    let directory = atomos_testkit::shallow::directory("secrets-stop").expect("a directory");
    let output = Run::new(std::env::current_exe().expect("the test program"))
        .args(["--exact", CASE])
        .env(BUS, bus.address())
        .env(DIRECTORY, directory.path())
        .timeout(Timeout::Answer)
        .stderr_to_stdout()
        .output()
        .expect("the test program again");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

/// The child's part: the provider on the session bus at `bus`, its places
/// in `directory`, stopped by `SIGTERM`.
fn stopped(bus: &str, directory: &Path) {
    // The stop blocked in this, the process's one thread, as the provider's
    // own source of it blocks it -- it stays blocked once the source is
    // dropped --, and sent: pending, the provider's source reads it.
    drop(Signals::new(&[Signal::TERM]).expect("the stop blocked"));
    let us = atomos_syscall::process::getpid().expect("our ID");
    kill_process(us, Signal::TERM).expect("the stop sent");
    let places = Places {
        data: directory.join("data"),
        runtime: directory.join("run"),
        bus: bus.to_owned(),
    };
    let mut told = Told::default();
    let mut journal = Recording::default();
    let code = serve(
        &places,
        Path::new("/proc"),
        &mut told,
        &mut journal,
        &[Signal::TERM],
    );
    assert_eq!(code, 0, "{journal:?}");
    assert_eq!(told.states(), ["READY=1", "STOPPING=1"]);
    assert_eq!(
        journal.said(),
        [SECRET_SERVICE_SERVING.name, SECRET_SERVICE_ENDED.name],
        "{journal:?}"
    );
    let ended = journal.entries.last().expect("its end said");
    assert_eq!(
        (ended.priority, ended.text.as_str()),
        (Priority::Notice, "ends, as SIGTERM asked")
    );
}
