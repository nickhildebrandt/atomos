// SPDX-License-Identifier: Apache-2.0

//! The service stopped by `SIGTERM`, as systemd stops it: a program of its
//! own, on its one thread -- the stop signals' source is made only in a
//! process of one thread (decision 0149), and the service runs on a thread
//! beside the test's in every other test.

mod common;

use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_event_loop::Signals;
use atomos_journal::notify::Told;
use atomos_power::program::{Kernel, Pace, Places, SOCKET, serve};
use atomos_syscall_process::process::{Signal, kill_process};
use atomos_test_harness::{Threads, Trial};

fn main() -> ExitCode {
    let cases = vec![Trial::test(
        "a_stop_signal_ends_the_service_in_order_and_is_said",
        || {
            a_stop_signal_ends_the_service_in_order_and_is_said();
            Ok(())
        },
    )];
    // Every case on this, the program's one thread (the module's reason).
    atomos_test_harness::main(Threads::Main, |_| cases)
}

/// Verifies: REQ-SERVING-6. Technique: state-transition. Oracle:
/// `sd_notify(3)`'s `STOPPING=1`, `pid_namespaces(7)`.
///
/// `SIGTERM` -- systemd's stop -- pending as the service starts, a
/// connection waiting: it ends at its first dispatch, after it said it is
/// ready, systemd told it stops, the signal said, and its status 0 -- the
/// stop asked, nothing failed; the first process of a PID namespace of its
/// own, it would otherwise wait for `SIGKILL`.
fn a_stop_signal_ends_the_service_in_order_and_is_said() {
    let root = common::directory();
    common::intel_laptop(&root.path().join("sys"));
    // The socket systemd's socket unit hands the service, bound by its
    // path, which an address holds only 107 bytes of (§5d rule 31).
    let run = atomos_testkit::shallow::directory("power-stop").expect("a directory");
    let name = Path::new(SOCKET).file_name().expect("a file's name");
    let socket = run.path().join(name);
    let listener = UnixListener::bind(&socket).expect("bound");
    let places = Places {
        sysfs: root.path().join("sys"),
        peers: atomos_peer::Roots {
            groups: PathBuf::from("/nonexistent/cgroup"),
            users: PathBuf::from("/nonexistent/users"),
            sessions: PathBuf::from("/nonexistent/sessions"),
        },
        remembered: root.path().join("profile"),
        manager: "unix:path=/nonexistent/dbus/system_bus_socket".to_owned(),
    };
    let (_announce, heard) = UnixStream::pair().expect("a pair");
    // A caller connected before the service starts, held open.
    let _connected = UnixStream::connect(&socket).expect("connected");
    // The stop blocked in this, the process's one thread, as the service's
    // own source of it blocks it -- it stays blocked once the source is
    // dropped --, and sent: pending, the service's source reads it.
    drop(Signals::new(&[Signal::TERM]).expect("the stop blocked"));
    let us = atomos_syscall::process::getpid().expect("our ID");
    kill_process(us, Signal::TERM).expect("the stop sent");
    let mut told = Told::default();
    let mut journal = Vec::new();
    let code = serve(
        &places,
        Ok(OwnedFd::from(listener)),
        &mut told,
        Kernel::over(OwnedFd::from(heard), atomos_testkit::uevent::played),
        &mut journal,
        Pace::MACHINE,
        &[Signal::TERM],
    );
    let journal = String::from_utf8_lossy(&journal);
    assert_eq!(code, 0, "{journal}");
    assert_eq!(told.states(), ["READY=1", "STOPPING=1"]);
    assert!(
        journal.ends_with("<5>atomos-power: stopping, as SIGTERM asked\n"),
        "{journal}"
    );
}
