// SPDX-License-Identifier: Apache-2.0

//! A command told while the test's own process is stopped and continued --
//! what `Ctrl-Z` and `fg`, a debugger or a cgroup's freezer does to the
//! loader (CONTRIBUTING.md §5d rule 38): a write and a read on a socket
//! with a timeout end in `EINTR` then (signal(7)), and the client makes
//! each again with what is left of its time, so that the command is told
//! and its answer read as if nothing had happened.
//!
//! The breaker is a shell of the test's own, which stops the test's process
//! and lets it continue, with no handler installed: the one way to
//! interrupt a read without one. Stopping the process stops every test
//! running in it, so these are a binary of their own, run one at a time.

use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use atomos_testkit::timeout::Timeout;
use atomos_unbound_control::command::{self, Command, Data, Record};
use atomos_unbound_control::reply::Reply;
use atomos_unbound_control::tell;

/// One test at a time: a stop stops every thread of the process.
static ALONE: Mutex<()> = Mutex::new(());

/// The system calls a thread blocked on a socket waits in, numbered as
/// x86-64 numbers them -- the one architecture atomos builds for (§5):
/// `read` and `recvfrom` for a read, `write` and `sendto` for a write.
const READS: [&str; 2] = ["0", "45"];
const WRITES: [&str; 2] = ["1", "44"];

/// Returns once the thread at `task` waits in one of `calls`.
///
/// # Panics
///
/// Where it does not within [`Timeout::Answer`].
fn awaited(task: &Path, calls: &[&str]) {
    let deadline = Instant::now() + Timeout::Answer.duration();
    loop {
        let waits = std::fs::read_to_string(task.join("syscall")).is_ok_and(|said| {
            said.split_whitespace()
                .next()
                .is_some_and(|call| calls.contains(&call))
        });
        if waits {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{} never came to wait in {calls:?}",
            task.display()
        );
        std::thread::yield_now();
    }
}

/// The test's process stopped and continued by a shell of its own.
fn stopped_and_continued() {
    let status = atomos_testkit::run::command("sh")
        .arg("-c")
        .arg(format!(
            "kill -STOP {pid} && sleep 0.2 && kill -CONT {pid}",
            pid = std::process::id()
        ))
        .status()
        .expect("sh runs");
    assert!(status.success(), "{status:?}");
}

/// `command` told over a socket of the test's own in a thread, to a
/// stand-in that waits to be told to go on before it reads (`deaf`) or
/// before it answers: the process stopped and continued while the client
/// waits in one of `calls`, then the stand-in let go. What the client read,
/// and what the stand-in did.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn told_across_a_stop(
    command: Command,
    answer: &'static [u8],
    deaf: bool,
    calls: &[&str],
) -> (Reply, Vec<u8>) {
    let directory = atomos_testkit::shallow::directory("unbound-control")
        .expect("a directory of the test's own");
    let socket = directory.path().join("control");
    let listener = UnixListener::bind(&socket).expect("a socket of the test's own");
    let (go, going) = mpsc::channel::<()>();
    let serving = std::thread::spawn(move || {
        let (mut stream, _) = UnixListener::accept(&listener).expect("the client's connection");
        if deaf {
            going.recv().expect("let go");
        }
        let mut read = Vec::new();
        let mut byte = [0];
        let ended = |read: &[u8]| {
            if read.starts_with(b"UBCT1 local_datas") {
                read.ends_with(b"\n\x04\n")
            } else {
                read.ends_with(b"\n")
            }
        };
        while !ended(&read) {
            stream.read_exact(&mut byte).expect("the request");
            read.push(byte[0]);
        }
        if !deaf {
            going.recv().expect("let go");
        }
        stream.write_all(answer).expect("answered");
        read
    });
    let (task, tasked) = mpsc::channel();
    let telling = std::thread::spawn(move || {
        task.send(std::fs::read_link("/proc/thread-self").expect("the kernel's /proc"))
            .expect("said");
        tell(&socket, &command, Timeout::Answer.duration())
    });
    let task = PathBuf::from("/proc").join(tasked.recv().expect("the thread's task"));
    awaited(&task, calls);
    stopped_and_continued();
    go.send(()).expect("let go");
    let reply = telling.join().expect("the client").expect("an answer");
    drop(directory);
    (reply, serving.join().expect("the stand-in"))
}

/// Verifies: REQ-UNBOUND-3. Technique: fault-injection. Oracle: specification.
#[test]
fn a_read_interrupted_by_a_stop_is_made_again() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let reload = Command::AuthZoneReload("loaded.example".parse().expect("a name"));
    let (reply, read) = told_across_a_stop(reload.clone(), b"ok\n", false, &READS);
    assert_eq!(reply, Reply::Done);
    assert_eq!(read, command::request(&reload));
}

/// Verifies: REQ-UNBOUND-3. Technique: fault-injection. Oracle: specification.
#[test]
fn a_write_interrupted_by_a_stop_is_made_again() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    // More records than a socket's buffer holds, so that the write waits
    // for the stand-in to read.
    let record = Record {
        name: "laptop.lan.example".parse().expect("a name"),
        ttl: 60,
        data: Data::A("192.168.10.23".parse().expect("an address")),
    };
    let flood = Command::LocalDatas(vec![record; 40_000]);
    let (reply, read) = told_across_a_stop(flood.clone(), b"added 40000 datas\n", true, &WRITES);
    assert_eq!(reply, Reply::Done);
    assert_eq!(read, command::request(&flood));
}
