// SPDX-License-Identifier: Apache-2.0

//! The interface's server out of descriptors: a connection the kernel
//! cannot hand over rests the socket, so that its owner's loop turns on
//! no event at all, until a held connection ends -- and then it is
//! accepted -- or its owner publishes.
//!
//! A test binary of its own: the limit of descriptors is the process's,
//! and no other test may run beside it while it is lowered.

use std::io::{Read as _, Write as _};
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};

use atomos_syscall::event::{PollFd, poll};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, setrlimit};
use atomos_time_interface::server::{Product, Server};
use atomos_time_interface::{INTERFACE, STATUS, Synchronisation};

/// The lowest descriptor number free with every number below it in use:
/// the gaps below the highest open one filled with copies, kept in
/// `fillers`, so that the next descriptors are numbered from it on.
fn first_free(fillers: &mut Vec<OwnedFd>) -> u64 {
    let highest = std::fs::read_dir("/proc/self/fd")
        .expect("the descriptors")
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<u64>().ok())
        .max()
        .expect("some");
    loop {
        let copy = atomos_syscall::io::dup(std::io::stdin()).expect("a copy");
        let number = u64::try_from(copy.as_raw_fd()).expect("positive");
        if number >= highest {
            // The listing's own descriptor was the highest; this one is
            // past every gap.
            return number;
        }
        fillers.push(copy);
    }
}

/// The process's descriptors limited to numbers below `to`, at most
/// `maximum`.
fn limit(to: u64, maximum: Option<u64>) {
    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(to),
            maximum,
        },
    )
    .expect("limited");
}

/// How many of the descriptors `server` has its owner wait on are ready
/// now: a turn of the owner's loop, which waits on nothing else.
fn turn(server: &Server) -> usize {
    let watched = server.watched();
    let mut descriptors: Vec<PollFd<'_>> = watched
        .iter()
        .map(|(descriptor, events)| PollFd::new(descriptor, *events))
        .collect();
    let at_once = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    poll(&mut descriptors, Some(&at_once)).expect("looked")
}

/// Requirement: decision 0207 and the review of timeinterface (finding
/// 4) -- an accept that keeps failing never makes the owner's loop turn
/// without an event. Technique: fault injection, the process's limit of
/// descriptors reached with a connection waiting on the socket. Oracle:
/// poll(2) itself, a hundred turns counted, none with anything ready;
/// then the connection that waited, answered once another ended.
#[test]
fn a_socket_no_connection_can_be_taken_from_rests_until_a_held_one_ends() {
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory.path().join(INTERFACE);
    let mut server = Server::listening(
        UnixListener::bind(&path).expect("bound"),
        Product {
            name: "a test",
            version: "0",
        },
        Synchronisation::default(),
    )
    .expect("served");
    let held = UnixStream::connect(&path).expect("connected");
    server.served();
    assert_eq!(server.watched().len(), 2, "the socket and the one held");
    let before = getrlimit(Resource::Nofile).expect("the limit");
    let mut fillers = Vec::new();
    let free = first_free(&mut fillers);
    // Room for a caller's socket alone: the server cannot take it.
    limit(free + 1, before.maximum);
    let mut waiting = UnixStream::connect(&path).expect("connected");
    assert_eq!(turn(&server), 1, "the socket, a connection on it");
    server.served();
    let notes = server.notes();
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(
        notes[0].starts_with("a connection could not be accepted: "),
        "{notes:?}"
    );
    // The socket rests: a hundred turns, not one of them with an event.
    let turned = (0..100).filter(|_| turn(&server) > 0).count();
    assert_eq!(turned, 0);
    // The held connection ends -- the caller's number taken again at
    // once, so that only the server's end of it frees one: an event, and
    // the socket is waited on again.
    drop(held);
    fillers.push(atomos_syscall::io::dup(std::io::stdin()).expect("a copy"));
    assert_eq!(turn(&server), 1, "the held connection, ended");
    server.served();
    assert_eq!(turn(&server), 1, "the socket again");
    // Taken in the room the held one left -- and the socket rests again,
    // as the kernel refuses the next accept with no descriptor left
    // whether a connection waits or not (accept(2), `EMFILE`).
    server.served();
    assert_eq!(server.watched().len(), 1, "the one taken alone");
    let notes = server.notes();
    assert_eq!(notes.len(), 1, "{notes:?}");
    // Room again, and something published -- the owner's round: the
    // socket is waited on again.
    setrlimit(Resource::Nofile, before).expect("restored");
    drop(fillers);
    server.publish(Synchronisation::default());
    assert_eq!(server.watched().len(), 2, "the socket and the one taken");
    waiting
        .write_all(format!("{{\"method\":\"{STATUS}\"}}\0").as_bytes())
        .expect("sent");
    server.served();
    // Answered within that turn: the reply is there to read, unwaited.
    waiting.set_nonblocking(true).expect("not waiting");
    let mut answer = Vec::new();
    let mut byte = [0_u8; 1];
    loop {
        waiting.read_exact(&mut byte).expect("an answer");
        if byte == [0] {
            break;
        }
        answer.push(byte[0]);
    }
    let answer: atomos_json::Value = atomos_json::from_slice(&answer).expect("JSON");
    assert_eq!(answer.get("error"), None, "{answer}");
    assert_eq!(server.notes(), Vec::<String>::new());
}
