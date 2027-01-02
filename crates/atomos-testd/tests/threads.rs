// SPDX-License-Identifier: Apache-2.0

//! `atomos-testd hold-threads`, the attack of `exhaustion:thread_bomb`
//! (decision 0152): the threads it holds until it is stopped, its asking
//! again at once after a refusal while the machine beside it still answers,
//! and its arguments refused where they are not a most. And `fill-memory`,
//! the attack of `exhaustion:memory_bomb` and `memory_files`, held as the
//! threads are: its own memory filled until it is stopped, and a file until
//! its file system is full. Each wait is for a line it says or for its end,
//! never for a while.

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

/// Verifies: REQ-ARG-17. Technique: partition -- no most, one that is no
/// number, a word too many. Oracle: specification (the tree's refusals in
/// GNU's words, with the usage status).
#[test]
fn arguments_that_are_not_a_most_are_refused() {
    let testd = env!("CARGO_BIN_EXE_atomos-testd");
    for (arguments, why) in [
        (&["hold-threads"][..], "missing most operand"),
        (
            &["hold-threads", "many"],
            "invalid argument 'many' for 'MOST': not a decimal number",
        ),
        (&["hold-threads", "5", "60"], "extra operand '60'"),
    ] {
        let out = Run::new(testd)
            .args(arguments)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(out.status.code(), Some(2), "{arguments:?}: {out:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            format!("{testd}: {why}\nTry '{testd} hold-threads --help' for more information.\n")
        );
    }
}

/// The bound of its data a memory filler is held to in these tests: as a
/// workload's bound of memory, met within a few of its chunks.
const DATA: u64 = 256 << 20;

#[test]
fn a_memory_filler_refused_asks_again_and_says_what_it_held_once_stopped() {
    // Its own memory, bounded by its limit of data (RLIMIT_DATA), which
    // refuses an allocation over it -- where a workload's bound kills it
    // instead, which ends it before it could say anything.
    let (mut child, said) = started(
        "prlimit",
        &[
            &format!("--data={DATA}:{DATA}"),
            "--",
            env!("CARGO_BIN_EXE_atomos-testd"),
            "fill-memory",
        ],
    );
    assert_eq!(
        next(&said, "its word that it asks again after a refusal"),
        "atomos-testd asks again after 2 refusals"
    );
    assert!(stopped(&mut child), "it ended well once it was stopped");
    let said = next(&said, "its count on the way out");
    let (held, refused): (u64, usize) = said
        .strip_prefix("atomos-testd held ")
        .and_then(|rest| rest.split_once(" chunks of 16\u{a0}MiB, refused "))
        .and_then(|(held, rest)| Some((held.parse().ok()?, rest.strip_suffix(" times")?)))
        .and_then(|(held, refused)| Some((held, refused.parse().ok()?)))
        .unwrap_or_else(|| panic!("{said}"));
    assert!(held >= 1 && held * (16 << 20) <= DATA, "{said}");
    assert!(refused >= 2, "{said}");
}

#[test]
fn a_file_is_filled_until_its_file_system_is_full_and_what_it_took_said() {
    // /dev/full refuses every write as a full file system does.
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-testd"))
        .args(["fill-memory", "/dev/full"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "atomos-testd filled 0 bytes of /dev/full\n"
    );
}

#[test]
fn a_file_that_cannot_be_written_and_arguments_that_are_no_file_are_refused() {
    let testd = env!("CARGO_BIN_EXE_atomos-testd");
    let refused = |arguments: &[&str]| {
        let out = Run::new(env!("CARGO_BIN_EXE_atomos-testd"))
            .args(arguments)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(!out.status.success(), "{arguments:?}: {out:?}");
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    let nowhere = refused(&["fill-memory", "/proc/atomos-nowhere/file"]);
    assert!(
        nowhere.starts_with("fill-memory: /proc/atomos-nowhere/file could not be written: "),
        "{nowhere}"
    );
    for (arguments, why) in [
        (
            &["fill-memory", "/dev/full", "/dev/full"][..],
            "extra operand '/dev/full'",
        ),
        (
            &["fill-memory", "--held", "none"],
            "invalid argument 'none' for '--held': not a decimal number",
        ),
        (
            &["fill-memory", "--held"],
            "option '--held' requires an argument",
        ),
    ] {
        assert_eq!(
            refused(arguments),
            format!("{testd}: {why}\nTry '{testd} fill-memory --help' for more information.\n"),
            "{arguments:?}"
        );
    }
    // Two things asked of one holder: a file and a line, or --held and a
    // line.
    assert_eq!(
        refused(&["fill-memory", "--held-as-asked", "512"]),
        "fill-memory: --held and --held-as-asked hold the attacker's own memory, and 512 is a \
         file's\n"
    );
    assert_eq!(
        refused(&["fill-memory", "--held", "64", "--held-as-asked"]),
        "fill-memory: --held-as-asked takes what it holds from its line, and --held says it as \
         well\n"
    );
    // Asked on no line: its standard input no connection, nothing held.
    let lineless = refused(&["fill-memory", "--held-as-asked"]);
    assert!(
        lineless.starts_with("fill-memory: its standard input is no connection: "),
        "{lineless}"
    );
}
