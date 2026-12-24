// SPDX-License-Identifier: Apache-2.0

//! The instrument held to programs whose keeping is known: this test binary
//! started again under memcheck as a worker that, for each line it is
//! sent, keeps the line's text, a descriptor or a thread -- or keeps
//! nothing, the text made and dropped -- and says the line back once it is
//! done. What it keeps is found where it was allocated, in every round;
//! what it keeps not, nowhere.

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::fd::AsFd as _;
use std::process::{ChildStdout, Stdio};

use atomos_syscall::process::{PidfdFlags, pidfd_open};
use atomos_syscall_process::process::Pid;
use atomos_testkit::retained::{Kept, LEAST_WARM_UP, Memcheck, Retention};
use atomos_testkit::run;
use atomos_testkit::timeout::Timeout;

/// The variable that makes this binary the worker, and says what it keeps.
const CHILD: &str = "ATOMOS_TESTKIT_RETAINED_CHILD";

/// The test that is the worker's part.
const WORKER: &str = "the_worker_keeps_for_each_line_what_its_variable_says_when_it_is_one";

/// The worker's part: for each line of its standard input, keep what
/// [`CHILD`] says -- `text`, a `byte`, a `descriptor`, a `thread`, or
/// `nothing` -- then say the line back.
#[test]
fn the_worker_keeps_for_each_line_what_its_variable_says_when_it_is_one() {
    let Some(keeping) = std::env::var_os(CHILD) else {
        return;
    };
    let mut texts: Vec<String> = Vec::new();
    let mut bytes: Vec<u8> = Vec::new();
    let mut descriptors = Vec::new();
    let mut threads = Vec::new();
    for line in std::io::stdin().lines() {
        let line = line.expect("a line");
        match keeping.to_str() {
            Some("text") => texts.push(line.repeat(64)),
            Some("byte") => bytes.push(line.len().to_le_bytes()[0]),
            Some("descriptor") => {
                descriptors.push(std::fs::File::open("/dev/null").expect("opened"));
            }
            Some("thread") => {
                // Each thread waits for a message that never comes, until
                // the worker ends: its sender is kept.
                let (sender, receiver) = std::sync::mpsc::channel::<()>();
                std::thread::spawn(move || receiver.recv());
                threads.push(sender);
            }
            _ => drop(line.repeat(64)),
        }
        // A line of standard output is written whole when it ends.
        println!("done {line}");
    }
    std::process::exit(0);
}

/// What the worker under memcheck keeps of each line when it keeps
/// `keeping`, and memcheck's log.
fn retained(keeping: &str, warm_up: u32) -> (Retention, String) {
    let memcheck = Memcheck::new().expect("the instrument");
    let mut worker = memcheck
        .command(std::env::current_exe().expect("this binary"))
        .args(["--exact", WORKER, "--test-threads=1", "--nocapture"])
        .env(CHILD, keeping)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the worker started");
    let pid = Pid::from_child(worker.id()).expect("its process");
    let process = pidfd_open(pid, PidfdFlags::empty()).expect("its pidfd");
    let mut input = worker.stdin.take().expect("its input");
    let mut output = BufReader::new(worker.stdout.take().expect("its output"));
    let mut sent = 0_u32;
    // The first line waits for memcheck to start the worker as well.
    let mut within = Timeout::Start;
    let retention = memcheck.retention(worker.id(), warm_up, || {
        sent += 1;
        writeln!(input, "line {sent}").expect("sent");
        input.flush().expect("sent");
        let answer = run::watched(process.as_fd(), within, || {
            line_said_back(&mut output, sent)
        })
        .expect("waited for");
        assert!(
            answer,
            "the worker ended before line {sent}: {}",
            memcheck.said()
        );
        within = Timeout::Answer;
    });
    drop(input);
    assert!(
        run::ended(&worker, Timeout::Start).expect("its end waited for"),
        "the worker did not end"
    );
    let status = worker.wait().expect("its status");
    assert!(status.success(), "{status}: {}", memcheck.said());
    let retention = retention
        .unwrap_or_else(|error| panic!("{}: {}", atomos_error::said(&error), memcheck.said()));
    (retention, memcheck.said())
}

/// Whether the worker said line `sent` back before its output ended,
/// passing over what libtest says around it -- the first answer comes
/// after libtest's `test <name> ... `, on the same line.
fn line_said_back(output: &mut BufReader<ChildStdout>, sent: u32) -> bool {
    let wanted = format!("done line {sent}\n");
    let mut line = String::new();
    loop {
        line.clear();
        match output.read_line(&mut line) {
            Ok(0) | Err(_) => return false,
            Ok(_) if line.ends_with(&wanted) => return true,
            Ok(_) => {}
        }
    }
}

#[test]
fn text_kept_for_each_line_is_found_where_the_worker_allocated_it() {
    // A breaker of the instrument: a place that keeps for every
    // repetition, in a collection that also only grows.
    let (retention, log) = retained("text", 2);
    let places: Vec<&Vec<String>> = retention
        .kept
        .iter()
        .filter_map(|kept| match kept {
            Kept::Memory(site) => Some(&site.frames),
            _ => None,
        })
        .collect();
    assert!(
        places.iter().any(|frames| frames
            .iter()
            .any(|frame| frame.contains("the_worker_keeps_for_each_line_what_its_variable_says"))),
        "{retention}{log}"
    );
    // 2 repetitions of warm-up asked, 8 done -- the least -- then 8, 16 and
    // 32.
    let repetitions: Vec<u32> = retention
        .checkpoints
        .iter()
        .map(|checkpoint| checkpoint.repetitions)
        .collect();
    assert_eq!(repetitions, [8, 16, 32, 64]);
    assert!(
        retention.slope().is_some_and(|slope| slope > 0.0),
        "{retention}"
    );
}

#[test]
fn a_descriptor_and_a_thread_kept_for_each_line_are_counted() {
    let (descriptors, log) = retained("descriptor", LEAST_WARM_UP);
    assert!(
        descriptors
            .kept
            .iter()
            .any(|kept| matches!(kept, Kept::Descriptors(_))),
        "{descriptors}{log}"
    );
    let (threads, log) = retained("thread", LEAST_WARM_UP);
    assert!(
        threads
            .kept
            .iter()
            .any(|kept| matches!(kept, Kept::Threads(_))),
        "{threads}{log}"
    );
}

#[test]
fn a_worker_that_keeps_nothing_is_found_to_keep_nothing() {
    // The passer: the same work, its text dropped at once.
    let (retention, log) = retained("nothing", LEAST_WARM_UP);
    assert_eq!(retention.kept, [], "{retention}{log}");
    assert_eq!(retention.spread, [], "{retention}{log}");
}

#[test]
fn a_collection_of_bytes_that_gains_one_for_each_line_is_kept_however_short_the_warm_up_asked() {
    // A breaker at the edge of the doubling: a `Vec<u8>` begins at eight
    // bytes, so that from a warm-up of four lines it is not reallocated in
    // the first round. The warm-up is never shorter than eight.
    let (retention, log) = retained("byte", 4);
    assert!(
        retention.kept.iter().any(|kept| match kept {
            Kept::Memory(site) =>
                site.frames
                    .iter()
                    .any(|frame| frame
                        .contains("the_worker_keeps_for_each_line_what_its_variable_says")),
            _ => false,
        }),
        "{retention}{log}"
    );
}
