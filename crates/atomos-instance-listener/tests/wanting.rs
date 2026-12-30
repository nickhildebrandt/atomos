// SPDX-License-Identifier: Apache-2.0

//! The listener out of descriptors after an accept: a connection it took,
//! for whose call to the issuer the process has no descriptor left, closes
//! unanswered and pauses the listening socket as a failed accept does --
//! the program's want, said as such and never as the issuer's. A test
//! binary of its own: it lowers the process's limit of open descriptors,
//! which every test beside it in one process would feel.

#[path = "common/instances.rs"]
mod instances;

use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::rc::Rc;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use atomos_event_loop::EventLoop;
use atomos_instance_listener::program::{Listening, caps};
use atomos_journal::message::instance_listener::{
    INSTANCE_CONNECTION_REFUSED, INSTANCE_ISSUER_NOT_REACHED,
};
use atomos_journal::message::journal::{ACCEPTING_AGAIN, CONNECTION_NOT_ACCEPTED};
use atomos_journal::{Priority, Recorded, Sending};
use atomos_monotonic::Moved;
use atomos_serving::Census;
use atomos_serving::accepting::{FIRST_PAUSE, Failures, ListeningSocket};
use atomos_syscall_process::Errno;
use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, setrlimit};
use atomos_testkit::timeout::Timeout;

use instances::{closed_unanswered, vsock_peer};

/// `act` run with no descriptor free: the process's soft limit of open
/// descriptors lowered to the lowest descriptor free now, and raised back
/// after.
fn without_a_descriptor(act: impl FnOnce()) {
    let limit = getrlimit(Resource::Nofile).expect("the limit of open descriptors");
    // A file opened takes the lowest descriptor free.
    let lowest = std::fs::File::open("/dev/null").expect("/dev/null");
    let free = u64::try_from(lowest.as_raw_fd()).expect("a descriptor's number");
    drop(lowest);
    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(free),
            maximum: limit.maximum,
        },
    )
    .expect("the soft limit lowered");
    act();
    setrlimit(Resource::Nofile, limit).expect("the soft limit raised back");
}

/// The names of what was said so far, with their priorities.
fn said_so_far(
    said: &Receiver<Recorded>,
    heard: &mut Vec<Recorded>,
) -> Vec<(Priority, &'static str)> {
    heard.extend(said.try_iter());
    heard
        .iter()
        .map(|entry| {
            (
                entry.priority,
                entry.message.map_or("-", |message| message.name),
            )
        })
        .collect()
}

/// Verifies: REQ-IDENTITY-330, REQ-SERVING-2. Technique: fault-injection.
/// Oracle: specification.
///
/// A connection the listener took, for whose call to the issuer the
/// process has no descriptor, is closed unanswered and said as the
/// program's want at the error level -- before it listens, as a run's
/// first; once it listens, as its socket's run says it -- at each
/// doubling, the third in a row counted and not said --, the socket then
/// paused as after a failed accept. The breaker, the fault laid into the
/// span: the issuer is never blamed (`instance-issuer-not-reached`), and a
/// connection that waits is not taken a step before the pause's end on the
/// loop's clock, and is taken at it, the run's end said.
#[test]
fn a_connection_the_process_has_no_descriptor_to_serve_pauses_the_socket() {
    let directory = atomos_testkit::shallow::directory("instance-wanting").expect("a directory");
    let issuer = directory.path().join("issuer");
    let _queue = UnixListener::bind(&issuer).expect("the issuer's socket");
    let clock = Rc::new(Moved::new());
    let mut event_loop = EventLoop::on(Rc::clone(&clock)).expect("a loop");
    let (sending, said) = mpsc::channel::<Recorded>();
    let mut listening = Listening::new(
        event_loop.handle(),
        event_loop.stop(),
        Census::new(caps()).expect("the kernel's randomness"),
        issuer,
        Box::new(Sending(sending)),
    );
    let mut heard = Vec::new();
    // Before it listens: said as a run's first.
    let (before, connection) = UnixStream::pair().expect("a pair");
    without_a_descriptor(|| listening.taken(OwnedFd::from(connection), vsock_peer(3, 1_024)));
    assert!(closed_unanswered(before));
    assert_eq!(
        said_so_far(&said, &mut heard),
        [(Priority::Error, CONNECTION_NOT_ACCEPTED.name)]
    );
    let first = &heard[0].text;
    assert!(
        first.starts_with("the instance 3 is not answered: the instance channel's socket: ")
            && first.contains("Too many open files"),
        "{first}"
    );
    // Listening: the socket paused once the turn has ended.
    let path = directory.path().join("listening");
    let socket = UnixListener::bind(&path).expect("bound");
    socket.set_nonblocking(true).expect("not waiting");
    listening
        .listen(ListeningSocket::try_from(OwnedFd::from(socket)).expect("admitted"))
        .expect("listening");
    // Three in a row: said at the first and the second, the third counted
    // and not said -- at each doubling, as a run of failed accepts is --,
    // the pause the third's.
    let (mut failures, mut pause) = (Failures::default(), Duration::ZERO);
    for cid in 4..7 {
        let (taken, connection) = UnixStream::pair().expect("a pair");
        without_a_descriptor(|| {
            listening.taken(OwnedFd::from(connection), vsock_peer(cid, 1_024));
        });
        assert!(closed_unanswered(taken));
        pause = failures.failed("", &Errno::MFILE.into()).0;
    }
    listening.turned();
    let caller = UnixStream::connect(&path).expect("connected");
    let mut turn = |listening: &mut Listening| {
        event_loop
            .dispatch(Some(Duration::ZERO), listening)
            .expect("dispatched");
        listening.turned();
    };
    for _ in 0..4 {
        turn(&mut listening);
    }
    assert!(pause > FIRST_PAUSE, "{pause:?}");
    clock.advance(pause.checked_sub(Moved::LEAST_STEP).expect("a pause"));
    turn(&mut listening);
    assert_eq!(
        said_so_far(&said, &mut heard),
        [
            (Priority::Error, CONNECTION_NOT_ACCEPTED.name),
            (Priority::Error, CONNECTION_NOT_ACCEPTED.name),
            (Priority::Error, CONNECTION_NOT_ACCEPTED.name),
        ],
        "accepted within its pause"
    );
    // At the pause's end: the waiting connection taken, the run's end said.
    clock.advance(Moved::LEAST_STEP);
    let bound = Instant::now() + Timeout::Answer.duration();
    while !said_so_far(&said, &mut heard)
        .iter()
        .any(|(_, name)| *name == INSTANCE_CONNECTION_REFUSED.name)
    {
        assert!(Instant::now() < bound, "{heard:?}");
        turn(&mut listening);
    }
    assert_eq!(
        said_so_far(&said, &mut heard),
        [
            (Priority::Error, CONNECTION_NOT_ACCEPTED.name),
            (Priority::Error, CONNECTION_NOT_ACCEPTED.name),
            (Priority::Error, CONNECTION_NOT_ACCEPTED.name),
            (Priority::Info, ACCEPTING_AGAIN.name),
            (Priority::Warning, INSTANCE_CONNECTION_REFUSED.name),
        ]
    );
    assert!(
        heard[3].text.ends_with("after 3 failure(s) in a row"),
        "{}",
        heard[3].text
    );
    assert!(heard.iter().all(|entry| {
        entry
            .message
            .is_none_or(|message| message.id != INSTANCE_ISSUER_NOT_REACHED.id)
    }));
    assert!(closed_unanswered(caller));
}
