// SPDX-License-Identifier: Apache-2.0

//! `atomos-testd hold-threads`, the attack of `exhaustion:thread_bomb`
//! (decision 0152): the threads it holds until it is stopped, its asking
//! again at once after a refusal while the machine beside it still answers,
//! and its arguments refused where they are not a most. Each wait is for a
//! line it says or for its end, never for a while.

use std::io::{BufRead, BufReader};
use std::process::{Child, Stdio};
use std::sync::mpsc::{self, Receiver};

use atomos_syscall_process::process::{Pid, Signal, kill_process};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The holder started by `program` and `arguments`, and the lines it says,
/// each handed over as it comes.
fn started(program: &str, arguments: &[&str]) -> (Child, Receiver<String>) {
    let mut child = atomos_testkit::run::command(program)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("{program}: {}", atomos_error::said(&error)));
    let out = BufReader::new(child.stdout.take().expect("its standard output"));
    let (lines, said) = mpsc::channel();
    std::thread::spawn(move || {
        for line in out.lines().map_while(Result::ok) {
            if lines.send(line).is_err() {
                break;
            }
        }
    });
    (child, said)
}

/// The next line `said` hands over, within [`Timeout::Answer`]: named as
/// what was waited for where none came.
fn next(said: &Receiver<String>, waited: &str) -> String {
    said.recv_timeout(Timeout::Answer.duration())
        .unwrap_or_else(|_| panic!("{waited}, within {:?}", Timeout::Answer.duration()))
}

/// `child` stopped as its unit stops it, by `SIGTERM`, and its end waited
/// for within [`Timeout::Answer`]: whether it succeeded.
fn stopped(child: &mut Child) -> bool {
    let pid = Pid::from_raw(i32::try_from(child.id()).expect("a pid")).expect("a pid");
    kill_process(pid, Signal::TERM).expect("SIGTERM sent");
    let ended = atomos_testkit::run::ended(child, Timeout::Answer).expect("waited for its end");
    assert!(
        ended,
        "it ended within {:?} of its stop",
        Timeout::Answer.duration()
    );
    child.wait().expect("its status").success()
}

#[test]
fn it_holds_the_threads_it_is_told_until_it_is_stopped_and_says_so() {
    let (mut child, said) = started(env!("CARGO_BIN_EXE_atomos-testd"), &["hold-threads", "20"]);
    assert_eq!(
        next(&said, "its word that it holds its most"),
        "atomos-testd holds 20 threads"
    );
    assert!(stopped(&mut child), "it ended well once it was stopped");
    assert_eq!(
        next(&said, "its count on the way out"),
        "atomos-testd held 20 threads, refused 0 times"
    );
}

#[test]
fn a_holder_refused_every_thread_asks_again_while_the_machine_beside_it_answers() {
    // As a workload's bound of tasks refuses it: here the holder's own
    // limit of its account's tasks, one, which every thread it asks for
    // is over -- the kernel's EAGAIN, as `pids.max` answers.
    let (mut child, said) = started(
        "prlimit",
        &[
            "--nproc=1:1",
            "--",
            env!("CARGO_BIN_EXE_atomos-testd"),
            "hold-threads",
            "5",
        ],
    );
    assert_eq!(
        next(&said, "its word that it asks again after a refusal"),
        "atomos-testd asks again after 2 refusals"
    );
    // While it asks again at once, a program started beside it -- outside
    // its limit, as the base is outside the workload's -- runs and ends
    // within its bound.
    let beside = Run::new("true")
        .timeout(Timeout::Answer)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(beside.status.success(), "{beside:?}");
    assert!(stopped(&mut child), "it ended well once it was stopped");
    let said = next(&said, "its count on the way out");
    let refused: usize = said
        .strip_prefix("atomos-testd held 0 threads, refused ")
        .and_then(|rest| rest.strip_suffix(" times"))
        .and_then(|count| count.parse().ok())
        .unwrap_or_else(|| panic!("{said}"));
    assert!(refused >= 2, "{said}");
}

#[test]
fn arguments_that_are_not_a_most_are_refused() {
    for arguments in [
        &["hold-threads"][..],
        &["hold-threads", "many"],
        &["hold-threads", "5", "60"],
    ] {
        let out = Run::new(env!("CARGO_BIN_EXE_atomos-testd"))
            .args(arguments)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(!out.status.success(), "{arguments:?}: {out:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            "hold-threads: usage: hold-threads <most>\n"
        );
    }
}
