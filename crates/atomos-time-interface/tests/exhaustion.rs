// SPDX-License-Identifier: Apache-2.0

//! The interface's server out of descriptors: a connection the kernel
//! cannot hand over pauses the socket by the serving core's one backoff
//! (decision 0381), so that its owner's loop turns on no event at all but
//! the pause's end, until a held connection ends -- and then it is
//! accepted.
//!
//! A test binary of its own: the limit of descriptors is the process's,
//! and no other test may run beside it while it is lowered.

use std::io::{Read as _, Write as _};
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::time::{Duration, Instant};

use atomos_journal::message::journal::{ACCEPTING_AGAIN, CONNECTION_NOT_ACCEPTED};
use atomos_serving::accepting::LONGEST_PAUSE;
use atomos_syscall::event::{PollFd, poll};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, setrlimit};
use atomos_testkit::timeout::Timeout;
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

/// A turn of the owner's loop: `server`'s descriptors waited on, no
/// longer than the server says ([`Server::within`]) nor than `longest`,
/// and the server served. Whether anything was ready.
fn turn(server: &mut Server, longest: Duration) -> bool {
    let ready = {
        let watched = server.watched();
        let mut descriptors: Vec<PollFd<'_>> = watched
            .iter()
            .map(|(descriptor, events)| PollFd::new(descriptor, *events))
            .collect();
        let within = Timespec::from(
            server
                .within()
                .map_or(longest, |within| within.min(longest)),
        );
        poll(&mut descriptors, Some(&within)).expect("looked")
    };
    server.served();
    ready > 0
}

/// Requirement: decision 0207, decision 0381 and the review of
/// timeinterface (finding 4) -- an accept that keeps failing never makes
/// the owner's loop spin: the serving core pauses the socket, the owner
/// waits out the pause, and the run is said at its doublings alone.
/// Technique: fault injection, the process's limit of descriptors reached
/// with a connection waiting on the socket. Oracle: poll(2) itself -- the
/// owner's descriptors looked at during a pause of a quarter of a second
/// or more, no event among them though the connection waits -- then the
/// connection that waited, accepted once another ended, and answered.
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
    let a_moment = Duration::from_millis(5);
    let held = UnixStream::connect(&path).expect("connected");
    let deadline = Instant::now() + Timeout::Answer.duration();
    while server.watched().len() < 2 {
        assert!(Instant::now() < deadline, "not held in time");
        turn(&mut server, a_moment);
    }
    let before = getrlimit(Resource::Nofile).expect("the limit");
    let mut fillers = Vec::new();
    let free = first_free(&mut fillers);
    // Room for a caller's socket alone: the server cannot take it.
    limit(free + 1, before.maximum);
    let mut waiting = UnixStream::connect(&path).expect("connected");
    // The core pauses the socket, each pause double the last while the
    // kernel hands nothing over, and the owner waits it out: its
    // descriptors stay quiet throughout, though the connection waits.
    let deadline = Instant::now() + Timeout::Answer.duration();
    let mut notes = Vec::new();
    let paused = loop {
        assert!(Instant::now() < deadline, "never paused long: {notes:?}");
        turn(&mut server, a_moment);
        notes.extend(server.notes());
        if let Some(pause) = server.within()
            && pause >= LONGEST_PAUSE / 4
        {
            break pause;
        }
    };
    // A look at once, the pause a quarter of a second at least: no event.
    let ready = {
        let watched = server.watched();
        let mut descriptors: Vec<PollFd<'_>> = watched
            .iter()
            .map(|(descriptor, events)| PollFd::new(descriptor, *events))
            .collect();
        poll(&mut descriptors, Some(&Timespec::from(Duration::ZERO))).expect("looked")
    };
    assert_eq!(ready, 0, "an event while it pauses for {paused:?}");
    assert!(
        !notes.is_empty()
            && notes
                .iter()
                .all(|(_, message, _)| message.name == CONNECTION_NOT_ACCEPTED.name),
        "{notes:?}"
    );
    // The held connection ends -- the caller's number taken again at
    // once, so that only the server's end of it frees one -- and the
    // connection that waited is taken at the pause's end.
    drop(held);
    fillers.push(atomos_syscall::io::dup(std::io::stdin()).expect("a copy"));
    let deadline = Instant::now() + Timeout::Answer.duration();
    while !server
        .notes()
        .iter()
        .any(|(_, message, _)| message.name == ACCEPTING_AGAIN.name)
    {
        assert!(Instant::now() < deadline, "not accepted again in time");
        turn(&mut server, a_moment);
    }
    // Room again: the one taken is answered.
    setrlimit(Resource::Nofile, before).expect("restored");
    drop(fillers);
    waiting
        .write_all(format!("{{\"method\":\"{STATUS}\"}}\0").as_bytes())
        .expect("sent");
    waiting.set_nonblocking(true).expect("not waiting");
    let mut answer = Vec::new();
    let mut byte = [0_u8; 1];
    let deadline = Instant::now() + Timeout::Answer.duration();
    loop {
        assert!(Instant::now() < deadline, "not answered in time");
        turn(&mut server, a_moment);
        match waiting.read(&mut byte) {
            Ok(1) if byte == [0] => break,
            Ok(1) => answer.push(byte[0]),
            Ok(_) => panic!("ended unanswered"),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(error) => panic!("{}", atomos_error::said(&error)),
        }
    }
    let answer: atomos_json::Value = atomos_json::from_slice(&answer).expect("JSON");
    assert_eq!(answer.get("error"), None, "{answer}");
}
