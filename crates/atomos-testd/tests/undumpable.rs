// SPDX-License-Identifier: Apache-2.0

//! `atomos-testd hold-undumpable`, the secret holder of the person's own
//! the QEMU test `workflows` tries (finding attack-r48-1): it says its
//! process and its user namespace, which is the one it was executed in, or
//! one of its own made after its exec, and holds until it is stopped; the
//! files of its `/proc/<pid>` are root's, as the kernel keeps an undumpable
//! process's (`proc(5)`). Each wait is for a line it says or for its end,
//! never for a while.

use std::io::{BufRead, BufReader};
use std::os::unix::fs::MetadataExt as _;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};

use atomos_syscall_process::process::{Pid, Signal, kill_process};
use atomos_testkit::run::{Kept, Run};
use atomos_testkit::timeout::Timeout;

/// The holder started with `arguments`, kept beside the test as a server
/// is (it dies with the test however the test ends), and the lines it
/// says, each handed over as it comes.
fn the_holder(arguments: &[&str]) -> (Kept, Receiver<String>) {
    let mut kept = Kept::started(env!("CARGO_BIN_EXE_atomos-testd"), arguments)
        .unwrap_or_else(|error| panic!("atomos-testd: {}", atomos_error::said(&error)));
    let out = BufReader::new(kept.said().expect("its standard output"));
    let (lines, said) = mpsc::channel();
    std::thread::spawn(move || {
        for line in out.lines().map_while(Result::ok) {
            if lines.send(line).is_err() {
                break;
            }
        }
    });
    (kept, said)
}

/// The next line `said` hands over, within [`Timeout::Answer`].
fn its_line(said: &Receiver<String>, waited: &str) -> String {
    said.recv_timeout(Timeout::Answer.duration())
        .unwrap_or_else(|_| panic!("{waited}, within {:?}", Timeout::Answer.duration()))
}

/// The user namespace of this test's own process, as the kernel names it.
fn this_namespace() -> String {
    std::fs::read_link("/proc/self/ns/user")
        .expect("the test's own user namespace")
        .display()
        .to_string()
}

/// The holder started with `arguments`, its first line read: the user
/// namespace it says it is in, after its process was checked to be the
/// one it says and its `/proc/<pid>/environ` root's; then stopped by
/// `SIGTERM`, as its unit stops it, and its last line read -- which it
/// says only once its wait for the stop ended well, before it exits --
/// and its end, its standard output closed.
fn held_in(arguments: &[&str]) -> String {
    let (mut kept, said) = the_holder(arguments);
    let line = its_line(&said, "its word that it holds");
    let (pid, namespace) = line
        .strip_prefix("atomos-testd holds, undumpable, pid ")
        .and_then(|rest| rest.split_once(" in "))
        .unwrap_or_else(|| panic!("{line}"));
    assert_eq!(pid, kept.id().to_string(), "{line}");
    let owner = std::fs::metadata(format!("/proc/{pid}/environ"))
        .expect("its environment's file")
        .uid();
    assert_eq!(owner, 0, "an undumpable process's /proc/<pid> is root's");
    let raw = i32::try_from(kept.id()).expect("a pid");
    kill_process(Pid::from_raw(raw).expect("a pid"), Signal::TERM).expect("SIGTERM sent");
    assert_eq!(
        its_line(&said, "its word on the way out"),
        "atomos-testd held until it was stopped"
    );
    // Its end: its standard output closed, which the kernel does once the
    // process has exited -- after its last writes, its coverage's among
    // them, which a kill before it would cut off.
    assert_eq!(
        said.recv_timeout(Timeout::Answer.duration()),
        Err(RecvTimeoutError::Disconnected),
        "it ended within {:?} of its stop",
        Timeout::Answer.duration()
    );
    kept.stop();
    namespace.to_owned()
}

#[test]
fn the_holder_holds_undumpable_in_the_namespace_it_was_executed_in_until_it_is_stopped() {
    assert_eq!(held_in(&["hold-undumpable"]), this_namespace());
}

#[test]
fn the_holder_asked_for_its_own_namespace_makes_it_after_its_exec() {
    let namespace = held_in(&["hold-undumpable", "--own-namespace"]);
    assert!(namespace.starts_with("user:["), "{namespace}");
    assert_ne!(namespace, this_namespace());
}

/// Verifies: REQ-ARG-17. Technique: partition -- an option not its own, a
/// word too many. Oracle: specification (the tree's refusals in GNU's
/// words, with the usage status).
#[test]
fn arguments_that_are_not_its_own_are_refused() {
    let testd = env!("CARGO_BIN_EXE_atomos-testd");
    for (arguments, why) in [
        (
            &["hold-undumpable", "--own-name-space"][..],
            "unrecognized option '--own-name-space'",
        ),
        (
            &["hold-undumpable", "--own-namespace", "60"],
            "extra operand '60'",
        ),
    ] {
        let out = Run::new(testd)
            .args(arguments)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(out.status.code(), Some(2), "{arguments:?}: {out:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            format!("{testd}: {why}\nTry '{testd} hold-undumpable --help' for more information.\n")
        );
    }
}
