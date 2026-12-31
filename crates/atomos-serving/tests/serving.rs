// SPDX-License-Identifier: Apache-2.0

//! A service on the serving loop, as a service runs it: a listening socket
//! held to its caps, connections answered on the one thread whatever their
//! peers do, failures to accept waited out while the open connections are
//! served, and a stop signal that ends the run in order.
//!
//! A program of its own, every case on its one thread: the stop signals'
//! source is made only in a process of one thread (decision 0149), and a
//! case lowers the process's descriptor limit, which another case running
//! beside it would suffer. Each case's service is a line echo of the test's
//! own: what it answers is the test's oracle, never the module's code.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{ErrorKind, Read as _, Write as _};
use std::net::Shutdown;
use std::num::{NonZeroU32, NonZeroUsize};
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_event_loop::{
    EventLoop, LoopHandle, Readiness, RegistrationToken, TimeoutAction, Timer,
};
use atomos_journal::message::journal::{
    ACCEPTING_AGAIN, CONNECTION_CLOSED_AS_IT_CAME, CONNECTION_NOT_ACCEPTED, HOLDING_AGAIN,
    SOCKET_SHUT,
};
use atomos_journal::notify::Told;
use atomos_journal::{Priority, Said};
use atomos_serving::accepting::{AT_ONCE, Accepted, Accepting, FIRST_PAUSE};
use atomos_serving::{
    Caps, Connection, Conversation, Ended, HighWater, Queued, Served, Service, Serving, Turn,
};
use atomos_syscall::net::RecvFlags;
use atomos_syscall::process;
use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, setrlimit};
use atomos_syscall_process::process::{Signal, kill_process};
use atomos_test_harness::{Threads, Trial};
use atomos_testkit::timeout::Timeout;

fn main() -> ExitCode {
    let cases = vec![
        Trial::test(
            "a_stop_signal_ends_the_run_in_order_and_the_manager_hears_each_state",
            || {
                a_stop_signal_ends_the_run_in_order_and_the_manager_hears_each_state();
                Ok(())
            },
        ),
        Trial::test(
            "a_flood_past_the_caps_is_closed_as_it_comes_and_the_held_are_answered",
            || {
                a_flood_past_the_caps_is_closed_as_it_comes_and_the_held_are_answered();
                Ok(())
            },
        ),
        Trial::test(
            "a_peer_that_never_ends_its_line_or_never_reads_holds_no_other",
            || {
                a_peer_that_never_ends_its_line_or_never_reads_holds_no_other();
                Ok(())
            },
        ),
        Trial::test(
            "a_peer_that_never_reads_is_read_no_further_once_its_answers_reach_the_high_water",
            || {
                a_peer_that_never_reads_is_read_no_further_once_its_answers_reach_the_high_water();
                Ok(())
            },
        ),
        Trial::test(
            "a_socket_shut_for_reading_leaves_the_loop_said_once",
            || {
                a_socket_shut_for_reading_leaves_the_loop_said_once();
                Ok(())
            },
        ),
        Trial::test(
            "a_reserve_past_the_total_holds_only_whom_the_service_admits",
            || {
                a_reserve_past_the_total_holds_only_whom_the_service_admits();
                Ok(())
            },
        ),
        Trial::test(
            "a_caller_is_judged_once_and_its_judgement_handed_on",
            || {
                a_caller_is_judged_once_and_its_judgement_handed_on();
                Ok(())
            },
        ),
        Trial::test("a_caller_the_service_refuses_is_closed_as_it_comes", || {
            a_caller_the_service_refuses_is_closed_as_it_comes();
            Ok(())
        }),
        Trial::test(
            "a_flood_of_connections_is_accepted_a_few_at_each_readiness",
            || {
                a_flood_of_connections_is_accepted_a_few_at_each_readiness();
                Ok(())
            },
        ),
        Trial::test(
            "a_failure_to_accept_pauses_the_socket_while_the_open_connections_are_answered",
            || {
                a_failure_to_accept_pauses_the_socket_while_the_open_connections_are_answered();
                Ok(())
            },
        ),
        Trial::test(
            "a_close_ends_a_holder_s_pause_before_its_time_and_its_bound_holds",
            || {
                a_close_ends_a_holder_s_pause_before_its_time_and_its_bound_holds();
                Ok(())
            },
        ),
    ];
    // Every case on this, the program's one thread (the module's reason).
    atomos_test_harness::main(Threads::Main, |_| cases)
}

/// The bytes the echo lets wait on one connection before it reads no more
/// from it.
const HIGH: usize = 16 * 1024;

/// What one read of the echo's takes at most.
const READ: usize = 4096;

/// What the test's service holds: its connections, each answered line by
/// line, every line it said, each connection's failure that ended it, and
/// how many times a connection was told it was readable.
#[derive(Default)]
struct Echo {
    connections: BTreeMap<u64, Answering>,
    said: Vec<Said>,
    failed: Vec<ErrorKind>,
    next: u64,
    readable: usize,
}

/// One connection of the echo: what came of a line not yet ended, the
/// answers not yet sent, whether its source is to wait for room to send
/// them, and the source's registration.
struct Answering {
    connection: Connection,
    partial: Vec<u8>,
    queued: Vec<u8>,
    waiting: Queued,
    token: Option<RegistrationToken>,
}

/// A service socket at `path`, its connections held to `caps`, inserted
/// into `handle`: each connection a [`Conversation`] answered line by line,
/// its line said back as it ends; the socket's registration.
fn echo(handle: &LoopHandle<Echo>, path: &Path, caps: Caps) -> RegistrationToken {
    let listener = UnixListener::bind(path).expect("bound");
    echoed(
        handle,
        Serving::new(listener, "echo", caps).expect("serving"),
    )
}

/// `serving` inserted into `handle` as [`echo`] inserts its socket.
fn echoed(handle: &LoopHandle<Echo>, serving: Serving) -> RegistrationToken {
    let inner = handle.clone();
    handle
        .insert_source(serving, move |served, echo: &mut Echo| match served {
            Served::Said(said) => echo.said.push(said),
            Served::Connection(connection) => {
                let number = echo.next;
                echo.next += 1;
                let stream = connection.stream.try_clone().expect("its descriptor again");
                let waiting = Queued::new(HighWater::new(
                    NonZeroUsize::new(HIGH).expect("the high water"),
                ));
                let token = inner
                    .insert_source(
                        Conversation::new(stream, waiting.clone()),
                        move |ready, echo: &mut Echo| answered(echo, number, ready),
                    )
                    .expect("its connection inserted");
                echo.connections.insert(
                    number,
                    Answering {
                        connection,
                        partial: Vec::new(),
                        queued: Vec::new(),
                        waiting,
                        token: Some(token),
                    },
                );
            }
        })
        .expect("the socket inserted")
}

/// One readiness of connection `number`: one read of what came where it
/// is readable, each line ended answered, what is queued sent as far as
/// its peer takes it, and how much is left queued -- or the connection's
/// end, once its peer hung up or it failed, the failure kept.
fn answered(echo: &mut Echo, number: u64, ready: Readiness) -> Turn {
    match answering(echo, number, ready) {
        Ok(turn) => turn,
        Err(error) => {
            echo.connections.remove(&number);
            echo.failed.push(error.kind());
            Turn::Ended
        }
    }
}

/// [`answered`]'s reading and writing, which may fail.
fn answering(echo: &mut Echo, number: u64, ready: Readiness) -> Result<Turn, std::io::Error> {
    let Some(answering) = echo.connections.get_mut(&number) else {
        return Ok(Turn::Ended);
    };
    let mut ended = false;
    if ready.readable {
        echo.readable += 1;
        let mut buffer = [0; READ];
        match (&answering.connection.stream).read(&mut buffer) {
            Ok(0) => ended = true,
            Ok(count) => answering.partial.extend_from_slice(&buffer[..count]),
            Err(error) if error.kind() == ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
    }
    while let Some(end) = answering.partial.iter().position(|&byte| byte == b'\n') {
        let line: Vec<u8> = answering.partial.drain(..=end).collect();
        answering.queued.extend_from_slice(&line);
    }
    while !answering.queued.is_empty() {
        match (&answering.connection.stream).write(&answering.queued) {
            Ok(count) => {
                answering.queued.drain(..count);
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => break,
            Err(error) => return Err(error),
        }
    }
    if ended {
        echo.connections.remove(&number);
        return Ok(Turn::Ended);
    }
    Ok(Turn::Going {
        queued: answering.queued.len(),
    })
}

/// The loop turned until `done` holds of what it holds, within the
/// answer's bound.
fn until(event_loop: &mut EventLoop<Echo>, echo: &mut Echo, done: impl Fn(&Echo) -> bool) {
    let deadline = Instant::now() + Timeout::Answer.duration();
    while !done(echo) {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "not within the answer's bound");
        event_loop.dispatch(Some(left), echo).expect("dispatched");
    }
}

/// A directory of the test's own, shallow enough for a socket's address
/// in every checkout and build (§5d rule 31).
fn directory() -> tempfile::TempDir {
    atomos_testkit::shallow::directory("serving").expect("a directory")
}

/// Verifies: REQ-SERVING-6, REQ-SERVING-7. Technique: state-transition.
/// Oracle: specification.
///
/// `sd_notify(3)`'s states in their order -- `READY=1` once, `WATCHDOG=1`
/// while the loop turns where the manager watches, `STOPPING=1` at the end
/// -- and a `SIGTERM` sent to the process ending the run after its
/// dispatch, the signal named; a service that stops itself ends as
/// stopped.
fn a_stop_signal_ends_the_run_in_order_and_the_manager_hears_each_state() {
    let mut service = Service::<u32>::new(&[Signal::TERM]).expect("a service");
    let us = process::getpid().expect("our ID");
    // Past two of the watchdog's halves, the stop signal.
    service
        .handle()
        .insert_source(
            Timer::from_duration(Duration::from_millis(50)),
            move |_, turns| {
                *turns += 1;
                kill_process(us, Signal::TERM).expect("sent");
                TimeoutAction::Drop
            },
        )
        .expect("inserted");
    let mut told = Told::watched(Duration::from_millis(20));
    let mut turns = 0;
    let ended = service
        .serve(&mut turns, &mut told, |_| Some(Timeout::Answer.duration()))
        .expect("served");
    assert_eq!(ended, Ended::Signalled(Signal::TERM));
    // The signal is the run's, and leaves with it.
    assert!(
        format!("{service:?}").ends_with(", signalled: None }"),
        "{service:?}"
    );
    assert_eq!(turns, 1);
    let states = told.states();
    assert_eq!(states.first().map(String::as_str), Some("READY=1"));
    assert_eq!(states.last().map(String::as_str), Some("STOPPING=1"));
    let middle = &states[1..states.len() - 1];
    assert!(!middle.is_empty(), "{states:?}");
    assert!(
        middle.iter().all(|state| state == "WATCHDOG=1"),
        "{states:?}"
    );
    // Stopped by itself: no signal, and the manager not watching hears no
    // watchdog.
    let stop = service.stop();
    let mut told = Told::default();
    let ended = service
        .serve(&mut turns, &mut told, |turns| {
            *turns += 1;
            if *turns == 3 {
                stop.stop();
            }
            Some(Duration::ZERO)
        })
        .expect("served");
    assert_eq!(ended, Ended::Stopped);
    assert_eq!(told.states(), ["READY=1", "STOPPING=1"]);
    assert_eq!(turns, 3);
}

/// Verifies: REQ-SERVING-3. Technique: boundary. Oracle: specification.
///
/// A flood of one user's connections past the per-user cap (systemd.socket(5)'s
/// `MaxConnectionsPerSource=` semantics): those over it closed as they come
/// -- their peer reads the end at once --, the run said at its first and
/// each doubling and its end once a connection is held again, and the
/// connections held answered throughout.
fn a_flood_past_the_caps_is_closed_as_it_comes_and_the_held_are_answered() {
    let directory = directory();
    let path = directory.path().join("echo");
    let mut event_loop = EventLoop::<Echo>::new().expect("a loop");
    let caps = Caps::new(
        NonZeroU32::new(8).expect("8"),
        NonZeroU32::new(2).expect("2"),
    );
    let serving = echo(&event_loop.handle(), &path, caps);
    let mut echo = Echo::default();
    let mut held: Vec<UnixStream> = (0..2)
        .map(|_| UnixStream::connect(&path).expect("connected"))
        .collect();
    until(&mut event_loop, &mut echo, |echo| {
        echo.connections.len() == 2
    });
    let mut flood: Vec<UnixStream> = (0..20)
        .map(|_| UnixStream::connect(&path).expect("connected"))
        .collect();
    until(&mut event_loop, &mut echo, |echo| echo.said.len() == 5);
    for closed in &mut flood {
        ended_while(closed, &mut event_loop, &mut echo);
    }
    let counts: Vec<String> = echo
        .said
        .iter()
        .map(|(priority, message, line)| {
            assert_eq!(*priority, Priority::Warning);
            assert_eq!(*message, &CONNECTION_CLOSED_AS_IT_CAME);
            let (count, why) = line
                .strip_prefix("echo: a connection was closed as it came, ")
                .and_then(|rest| rest.split_once(" time(s) in a row: "))
                .unwrap_or_else(|| panic!("{line}"));
            assert!(
                why.starts_with("the user holds the most connections allowed, 2 (user "),
                "{line}"
            );
            count.to_owned()
        })
        .collect();
    assert_eq!(counts, ["1", "2", "4", "8", "16"]);
    // The held are answered all the while.
    for client in &mut held {
        assert_eq!(asked_while(client, &mut event_loop, &mut echo), b"ping\n");
    }
    // One gone, the next is held, and the run's end said.
    drop(held.pop());
    until(&mut event_loop, &mut echo, |echo| {
        echo.connections.len() == 1
    });
    let mut next = UnixStream::connect(&path).expect("connected");
    until(&mut event_loop, &mut echo, |echo| {
        echo.connections.len() == 2
    });
    assert_eq!(
        echo.said.last(),
        Some(&(
            Priority::Info,
            &HOLDING_AGAIN,
            "echo: holding connections again, after 20 closed in a row".to_owned()
        ))
    );
    assert_eq!(
        asked_while(&mut next, &mut event_loop, &mut echo),
        b"ping\n"
    );
    // The socket's source removed, its socket is closed: nothing connects.
    event_loop.handle().remove(serving).expect("removed");
    assert_eq!(
        UnixStream::connect(&path)
            .map_err(|error| error.kind())
            .err(),
        Some(ErrorKind::ConnectionRefused)
    );
}

/// The loop turned until `client` reads its connection's end, within the
/// answer's bound.
fn ended_while(client: &mut UnixStream, event_loop: &mut EventLoop<Echo>, echo: &mut Echo) {
    client.set_nonblocking(true).expect("not waiting");
    let deadline = Instant::now() + Timeout::Answer.duration();
    loop {
        match client.read(&mut [0; 1]) {
            Ok(0) => break,
            Ok(_) => panic!("an answer where the connection was to be closed"),
            Err(error) if error.kind() == ErrorKind::WouldBlock => {}
            Err(error) => panic!("{}", atomos_error::said(&error)),
        }
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "not closed within the answer's bound");
        // Woken by the socket's next connection, which closes this one.
        event_loop.dispatch(Some(left), echo).expect("dispatched");
    }
}

/// What `client` reads while the loop turns, until it read `length` bytes,
/// within the answer's bound.
fn read_while(
    client: &mut UnixStream,
    length: usize,
    event_loop: &mut EventLoop<Echo>,
    echo: &mut Echo,
) -> Vec<u8> {
    client.set_nonblocking(true).expect("not waiting");
    let mut read = Vec::new();
    let deadline = Instant::now() + Timeout::Answer.duration();
    loop {
        // Everything that came, read: a Unix socket's sender has room again
        // only once its peer has taken most of what waits (`unix_writable`),
        // so a read of less leaves it never writable.
        let mut buffer = [0; 16384];
        loop {
            match client.read(&mut buffer) {
                Ok(0) => panic!("the connection ended with {} of {length} read", read.len()),
                Ok(count) => read.extend_from_slice(&buffer[..count]),
                Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                Err(error) => panic!("{}", atomos_error::said(&error)),
            }
        }
        if read.len() >= length {
            return read;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "{} of {length} read", read.len());
        // Woken by the room the reads made, which the connection's source
        // waits for while something is queued on it.
        event_loop.dispatch(Some(left), echo).expect("dispatched");
    }
}

/// `ping` asked of the echo on `client` while the loop turns: its answer.
fn asked_while(
    client: &mut UnixStream,
    event_loop: &mut EventLoop<Echo>,
    echo: &mut Echo,
) -> Vec<u8> {
    client.write_all(b"ping\n").expect("asked");
    client.set_nonblocking(true).expect("not waiting");
    let mut answer = Vec::new();
    let deadline = Instant::now() + Timeout::Answer.duration();
    while answer.len() < 5 {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "not answered within the answer's bound");
        // Woken by the question, which the connection's source reads.
        event_loop.dispatch(Some(left), echo).expect("dispatched");
        let mut buffer = [0; 16];
        match client.read(&mut buffer) {
            Ok(count) => answer.extend_from_slice(&buffer[..count]),
            Err(error) if error.kind() == ErrorKind::WouldBlock => {}
            Err(error) => panic!("{}", atomos_error::said(&error)),
        }
    }
    client.set_nonblocking(false).expect("waiting again");
    answer
}

/// Verifies: REQ-SERVING-4, REQ-SERVING-1. Technique: scenario.
/// Oracle: specification.
///
/// A slow peer that sends half a line and nothing more, and a peer that
/// asks without end and never reads its answers, while a third asks: the
/// third is answered at once, and the one that never reads holds its
/// answers queued. Once it reads, they go out, nothing of its own coming
/// -- its descriptor waited for until it is writable; an answer queued on
/// the third from outside its callback goes out once its source is
/// registered again; and the flood's peer that leaves with an answer
/// unread, its end reset, ends its connection alone.
fn a_peer_that_never_ends_its_line_or_never_reads_holds_no_other() {
    let directory = directory();
    let path = directory.path().join("echo");
    let mut event_loop = EventLoop::<Echo>::new().expect("a loop");
    let caps = Caps::new(
        NonZeroU32::new(8).expect("8"),
        NonZeroU32::new(8).expect("8"),
    );
    echo(&event_loop.handle(), &path, caps);
    let mut echo = Echo::default();
    let mut slow = UnixStream::connect(&path).expect("connected");
    slow.write_all(b"half a li").expect("sent");
    let mut flooding = UnixStream::connect(&path).expect("connected");
    flooding.set_nonblocking(true).expect("not waiting");
    let mut asking = UnixStream::connect(&path).expect("connected");
    until(&mut event_loop, &mut echo, |echo| {
        echo.connections.len() == 3
    });
    // Asks until its own socket is full, reading nothing.
    let mut sent = Vec::new();
    let deadline = Instant::now() + Timeout::Answer.duration();
    loop {
        assert!(
            Instant::now() < deadline,
            "the flood never filled its socket"
        );
        let lines = b"x\n".repeat(2048);
        match (&flooding).write(&lines) {
            Ok(count) => sent.extend_from_slice(&lines[..count]),
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                // Woken by what the flood sent, which its source reads.
                let left = deadline.saturating_duration_since(Instant::now());
                event_loop
                    .dispatch(Some(left), &mut echo)
                    .expect("dispatched");
                if echo
                    .connections
                    .values()
                    .any(|answering| !answering.queued.is_empty())
                {
                    break;
                }
            }
            Err(error) => panic!("{}", atomos_error::said(&error)),
        }
    }
    assert_ne!(sent.len(), 0);
    let started = Instant::now();
    assert_eq!(
        asked_while(&mut asking, &mut event_loop, &mut echo),
        b"ping\n"
    );
    assert!(started.elapsed() < Timeout::Answer.duration());
    // The slow one has its half line, unanswered.
    let partial: Vec<&[u8]> = echo
        .connections
        .values()
        .map(|answering| answering.partial.as_slice())
        .filter(|partial| !partial.is_empty())
        .collect();
    assert_eq!(partial, [b"half a li".as_slice()]);
    // The flood's answers: every line it ended, said back as it reads.
    let ended = sent
        .iter()
        .rposition(|&byte| byte == b'\n')
        .map_or(0, |last| last + 1);
    assert_eq!(
        read_while(&mut flooding, ended, &mut event_loop, &mut echo),
        &sent[..ended]
    );
    // An answer queued from outside the third's callback, as another
    // connection's callback queues one: connections are numbered as they
    // were accepted, in the order they connected.
    let third = echo.connections.get_mut(&2).expect("the third connection");
    third.queued.extend_from_slice(b"told\n");
    assert!(third.waiting.set(third.queued.len()));
    let token = third.token.expect("its registration");
    event_loop.handle().update(token).expect("registered again");
    assert_eq!(
        read_while(&mut asking, 5, &mut event_loop, &mut echo),
        b"told\n"
    );
    // The flood's peer asks once more and leaves its answer unread.
    flooding.write_all(b"x\n").expect("asked");
    let deadline = Instant::now() + Timeout::Answer.duration();
    while atomos_syscall::net::recv(&flooding, &mut [0; 1], RecvFlags::PEEK).is_err() {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "not answered within the answer's bound");
        // Woken by the question, which the connection's source reads.
        event_loop
            .dispatch(Some(left), &mut echo)
            .expect("dispatched");
    }
    drop(flooding);
    until(&mut event_loop, &mut echo, |echo| !echo.failed.is_empty());
    assert_eq!(echo.failed, [ErrorKind::ConnectionReset]);
    assert_eq!(echo.connections.keys().copied().collect::<Vec<_>>(), [0, 2]);
    assert_eq!(
        asked_while(&mut asking, &mut event_loop, &mut echo),
        b"ping\n"
    );
    drop(slow);
}

/// What waits to be sent on all the echo's connections, in bytes.
fn queued(echo: &Echo) -> usize {
    echo.connections
        .values()
        .map(|answering| answering.queued.len())
        .sum()
}

/// `lines` asked of the echo on `client` without waiting: what it took.
fn asked(mut client: &UnixStream, lines: &[u8]) -> usize {
    match client.write(lines) {
        Ok(count) => count,
        Err(error) if error.kind() == ErrorKind::WouldBlock => 0,
        Err(error) => panic!("{}", atomos_error::said(&error)),
    }
}

/// Verifies: REQ-SERVING-1, REQ-SERVING-4. Technique: boundary. Oracle:
/// specification.
///
/// A peer that asks without end and never reads its answers: once what is
/// queued for it reaches the high water, its connection is read no more --
/// no callback is told it is readable, and its own socket fills until its
/// writes would wait --, what is queued staying below the high water and
/// one read; once it reads, every answer goes out and its connection is
/// read again.
fn a_peer_that_never_reads_is_read_no_further_once_its_answers_reach_the_high_water() {
    let directory = directory();
    let path = directory.path().join("echo");
    let mut event_loop = EventLoop::<Echo>::new().expect("a loop");
    let caps = Caps::new(
        NonZeroU32::new(8).expect("8"),
        NonZeroU32::new(8).expect("8"),
    );
    echo(&event_loop.handle(), &path, caps);
    let mut echo = Echo::default();
    let mut flooding = UnixStream::connect(&path).expect("connected");
    flooding.set_nonblocking(true).expect("not waiting");
    until(&mut event_loop, &mut echo, |echo| {
        echo.connections.len() == 1
    });
    let lines = b"x\n".repeat(READ);
    let mut sent = Vec::new();
    // Below the high water, what it asks is read as it comes.
    let deadline = Instant::now() + Timeout::Answer.duration();
    while queued(&echo) < HIGH {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "its answers never reached the high water");
        let count = asked(&flooding, &lines);
        sent.extend_from_slice(&lines[..count]);
        // Woken by what it asked, which its source reads.
        event_loop
            .dispatch(Some(left), &mut echo)
            .expect("dispatched");
    }
    // From the high water on, its socket fills, every question unread.
    let told = echo.readable;
    loop {
        assert!(Instant::now() < deadline, "its socket never filled");
        let count = asked(&flooding, &lines);
        if count == 0 {
            break;
        }
        sent.extend_from_slice(&lines[..count]);
        event_loop
            .dispatch(Some(Duration::ZERO), &mut echo)
            .expect("dispatched");
    }
    event_loop
        .dispatch(Some(Duration::ZERO), &mut echo)
        .expect("dispatched");
    assert_eq!(echo.readable, told);
    assert!(queued(&echo) < HIGH + READ, "{} queued", queued(&echo));
    // Once it reads, every line it ended is answered.
    let ended = sent
        .iter()
        .rposition(|&byte| byte == b'\n')
        .map_or(0, |last| last + 1);
    assert_eq!(
        read_while(&mut flooding, ended, &mut event_loop, &mut echo),
        &sent[..ended]
    );
    assert!(echo.readable > told);
}

/// Verifies: REQ-SERVING-10. Technique: state-transition. Oracle:
/// specification.
///
/// The service's socket shut for reading by another holder of it, as a
/// sandbox shuts the socket it was handed: ready at every wait with
/// nothing to accept, it leaves the loop at its first readiness, said once
/// at the warning level, and turns the loop no more.
fn a_socket_shut_for_reading_leaves_the_loop_said_once() {
    let directory = directory();
    let path = directory.path().join("echo");
    let mut event_loop = EventLoop::<Echo>::new().expect("a loop");
    let caps = Caps::new(
        NonZeroU32::new(8).expect("8"),
        NonZeroU32::new(8).expect("8"),
    );
    let listener = UnixListener::bind(&path).expect("bound");
    let copy = listener.try_clone().expect("a copy");
    let serving = Serving::new(listener, "echo", caps).expect("serving");
    event_loop
        .handle()
        .insert_source(serving, |served, echo: &mut Echo| match served {
            Served::Said(said) => echo.said.push(said),
            Served::Connection(_) => panic!("nothing connected"),
        })
        .expect("the socket inserted");
    let mut echo = Echo::default();
    UnixStream::from(OwnedFd::from(copy))
        .shutdown(Shutdown::Read)
        .expect("shut for reading");
    until(&mut event_loop, &mut echo, |echo| !echo.said.is_empty());
    // Out of the loop: a wait of nought finds nothing ready.
    event_loop
        .dispatch(Some(Duration::ZERO), &mut echo)
        .expect("dispatched");
    assert_eq!(
        echo.said,
        [(
            Priority::Warning,
            &SOCKET_SHUT,
            "echo: the socket was shut for reading, and accepts no connection any more".to_owned()
        )]
    );
}

/// Verifies: REQ-SERVING-3. Technique: boundary. Oracle: specification.
///
/// A service of one connection in all and a reserve of one: past the
/// total, a caller its rule does not admit is closed as it comes, one it
/// admits held and answered, and the reserve full, the next closed
/// whatever the rule says -- each closure said, and the run's end.
fn a_reserve_past_the_total_holds_only_whom_the_service_admits() {
    let directory = directory();
    let path = directory.path().join("echo");
    let mut event_loop = EventLoop::<Echo>::new().expect("a loop");
    let caps = Caps::new(NonZeroU32::MIN, NonZeroU32::new(8).expect("8")).with_reserve(1);
    let admits = Rc::new(Cell::new(false));
    let rule = Rc::clone(&admits);
    let serving = Serving::new(UnixListener::bind(&path).expect("bound"), "echo", caps)
        .expect("serving")
        .reserved_for(move |_, ()| rule.get());
    // Its rules are said by name alone.
    let said = format!("{serving:?}");
    assert!(
        said.contains("judging: Judging") && said.contains("reserved: Reserved"),
        "{said}"
    );
    echoed(&event_loop.handle(), serving);
    let mut echo = Echo::default();
    let _first = UnixStream::connect(&path).expect("connected");
    until(&mut event_loop, &mut echo, |echo| {
        echo.connections.len() == 1
    });
    let mut refused = UnixStream::connect(&path).expect("connected");
    ended_while(&mut refused, &mut event_loop, &mut echo);
    admits.set(true);
    let mut reserved = UnixStream::connect(&path).expect("connected");
    until(&mut event_loop, &mut echo, |echo| {
        echo.connections.len() == 2
    });
    assert_eq!(
        asked_while(&mut reserved, &mut event_loop, &mut echo),
        b"ping\n"
    );
    let mut past = UnixStream::connect(&path).expect("connected");
    ended_while(&mut past, &mut event_loop, &mut echo);
    let messages: Vec<&str> = echo
        .said
        .iter()
        .map(|(_, message, _)| message.name)
        .collect();
    assert_eq!(
        messages,
        [
            "connection-closed-as-it-came",
            "holding-again",
            "connection-closed-as-it-came"
        ]
    );
    let lines: Vec<&str> = echo.said.iter().map(|(.., line)| line.as_str()).collect();
    assert_eq!(lines.len(), 3, "{lines:?}");
    for closed in [lines[0], lines[2]] {
        assert!(
            closed.starts_with(
                "echo: a connection was closed as it came, 1 time(s) in a row: the service \
                 holds its most connections, 1 (user "
            ),
            "{closed}"
        );
    }
    assert_eq!(
        lines[1],
        "echo: holding connections again, after 1 closed in a row"
    );
}

/// Verifies: REQ-SERVING-3. Technique: state-transition. Oracle:
/// specification.
///
/// Each caller judged once, as its connection is accepted: what the
/// service's rule judged of it is handed on with its connection, and past
/// the total the reserve's rule reads it -- one service of one connection
/// in all, a reserve of one, kept for the second caller alone.
fn a_caller_is_judged_once_and_its_judgement_handed_on() {
    let directory = directory();
    let path = directory.path().join("judged");
    let mut event_loop = EventLoop::<Vec<Connection<u32>>>::new().expect("a loop");
    let caps = Caps::new(NonZeroU32::MIN, NonZeroU32::new(8).expect("8")).with_reserve(1);
    let judged = Rc::new(Cell::new(0_u32));
    let counting = Rc::clone(&judged);
    let serving = Serving::new(UnixListener::bind(&path).expect("bound"), "judged", caps)
        .expect("serving")
        .judging(move |_| {
            counting.set(counting.get() + 1);
            Ok::<_, std::io::Error>(counting.get())
        })
        .reserved_for(|_, judgement: &u32| *judgement == 2);
    event_loop
        .handle()
        .insert_source(serving, |served, held: &mut Vec<Connection<u32>>| {
            if let Served::Connection(connection) = served {
                held.push(connection);
            }
        })
        .expect("the socket inserted");
    let _clients: Vec<UnixStream> = (0..3)
        .map(|_| UnixStream::connect(&path).expect("connected"))
        .collect();
    let mut held = Vec::new();
    let deadline = Instant::now() + Timeout::Answer.duration();
    while judged.get() < 3 {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "not within the answer's bound");
        event_loop
            .dispatch(Some(left), &mut held)
            .expect("dispatched");
    }
    // The first below the total, the second in the reserve its judgement
    // keeps, the third closed; each judged once.
    let judgements: Vec<u32> = held.iter().map(|connection| connection.judged).collect();
    assert_eq!(judgements, [1, 2]);
    assert_eq!(judged.get(), 3);
}

/// Verifies: REQ-SERVING-3. Technique: partition. Oracle: specification.
///
/// A caller the service's rule of who may connect refuses is closed as it
/// comes, said with the rule's why -- shut, so that its peer reads the end
/// though another descriptor of it is open, as a child the service forked
/// holds one until it executes its program --; one it admits is held and
/// answered.
fn a_caller_the_service_refuses_is_closed_as_it_comes() {
    let directory = directory();
    let path = directory.path().join("echo");
    let mut event_loop = EventLoop::<Echo>::new().expect("a loop");
    let caps = Caps::new(
        NonZeroU32::new(8).expect("8"),
        NonZeroU32::new(8).expect("8"),
    );
    let stranger = Rc::new(Cell::new(true));
    let rule = Rc::clone(&stranger);
    let held = Rc::new(RefCell::new(Vec::new()));
    let holding = Rc::clone(&held);
    let serving = Serving::new(UnixListener::bind(&path).expect("bound"), "echo", caps)
        .expect("serving")
        .judging(move |stream| {
            holding.borrow_mut().push(stream.try_clone()?);
            if rule.get() {
                Err(std::io::Error::other("not the person"))
            } else {
                Ok(())
            }
        });
    echoed(&event_loop.handle(), serving);
    let mut echo = Echo::default();
    let mut refused = UnixStream::connect(&path).expect("connected");
    ended_while(&mut refused, &mut event_loop, &mut echo);
    assert_eq!(held.borrow().len(), 1, "a second descriptor still open");
    assert_eq!(
        echo.said,
        [(
            Priority::Warning,
            &CONNECTION_CLOSED_AS_IT_CAME,
            "echo: a connection was closed as it came, 1 time(s) in a row: not the person"
                .to_owned()
        )]
    );
    stranger.set(false);
    let mut admitted = UnixStream::connect(&path).expect("connected");
    assert_eq!(
        asked_while(&mut admitted, &mut event_loop, &mut echo),
        b"ping\n"
    );
}

/// Verifies: REQ-SERVING-4. Technique: boundary. Oracle: specification.
///
/// Forty connections waiting at once: one readiness of the socket takes
/// [`AT_ONCE`] of them and no more -- the sources the kernel readied
/// beside it are told before it takes the next --, the rest at the
/// readinesses after it.
fn a_flood_of_connections_is_accepted_a_few_at_each_readiness() {
    let directory = directory();
    let path = directory.path().join("echo");
    let mut event_loop = EventLoop::<Echo>::new().expect("a loop");
    let caps = Caps::new(
        NonZeroU32::new(64).expect("64"),
        NonZeroU32::new(64).expect("64"),
    );
    echo(&event_loop.handle(), &path, caps);
    let mut echo = Echo::default();
    let _clients: Vec<UnixStream> = (0..40)
        .map(|_| UnixStream::connect(&path).expect("connected"))
        .collect();
    event_loop
        .dispatch(Some(Timeout::Answer.duration()), &mut echo)
        .expect("dispatched");
    assert_eq!(echo.connections.len(), AT_ONCE);
    until(&mut event_loop, &mut echo, |echo| {
        echo.connections.len() == 40
    });
}

/// The process's descriptors taken up to its limit, lowered first so that
/// few are taken, and the limit given back as it is dropped.
struct Exhausted {
    taken: Vec<File>,
    limit: Rlimit,
}

impl Exhausted {
    fn new() -> Self {
        let highest = std::fs::read_dir("/proc/self/fd")
            .expect("the process's descriptors")
            .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<u64>().ok())
            .max()
            .expect("a descriptor open");
        let limit = getrlimit(Resource::Nofile).expect("the limit");
        setrlimit(
            Resource::Nofile,
            Rlimit {
                current: Some(highest + 16),
                maximum: limit.maximum,
            },
        )
        .expect("the descriptor limit lowered");
        let mut taken = Vec::new();
        loop {
            match File::open("/dev/null") {
                Ok(file) => taken.push(file),
                Err(error) => {
                    assert_eq!(
                        error.raw_os_error(),
                        Some(24),
                        "{}",
                        atomos_error::said(&error)
                    );
                    break;
                }
            }
        }
        Self { taken, limit }
    }

    /// A client connected to `path` with a descriptor given up for it.
    fn connect(&mut self, path: &Path) -> UnixStream {
        drop(self.taken.pop());
        UnixStream::connect(path).expect("a client connected")
    }
}

impl Drop for Exhausted {
    fn drop(&mut self) {
        self.taken.clear();
        setrlimit(Resource::Nofile, self.limit).expect("the limit given back");
    }
}

/// Verifies: REQ-SERVING-2. Technique: fault-injection. Oracle:
/// specification.
///
/// `EMFILE` injected -- the process's descriptors taken up to its limit --:
/// the socket pauses for each failure twice as long as the last, the run
/// said at its first, second and fourth failure and never at its third,
/// while a connection held before is answered; once descriptors are free
/// the waiting client is held and the run's end said.
fn a_failure_to_accept_pauses_the_socket_while_the_open_connections_are_answered() {
    let directory = directory();
    let path: PathBuf = directory.path().join("echo");
    let mut event_loop = EventLoop::<Echo>::new().expect("a loop");
    let caps = Caps::new(
        NonZeroU32::new(8).expect("8"),
        NonZeroU32::new(8).expect("8"),
    );
    echo(&event_loop.handle(), &path, caps);
    let mut echo = Echo::default();
    let mut held = UnixStream::connect(&path).expect("connected");
    until(&mut event_loop, &mut echo, |echo| {
        echo.connections.len() == 1
    });
    let mut exhausted = Exhausted::new();
    let failing = Instant::now();
    let _waiting = exhausted.connect(&path);
    until(&mut event_loop, &mut echo, |echo| echo.said.len() == 3);
    // The fourth failure, said third, came after the three pauses before
    // it, 10, 20 and 40 ms: a socket asked again at every dispatch fails
    // four times within a moment.
    assert!(
        failing.elapsed() >= Duration::from_millis(70),
        "{:?}",
        failing.elapsed()
    );
    // While the socket pauses, the held connection is answered.
    assert_eq!(
        asked_while(&mut held, &mut event_loop, &mut echo),
        b"ping\n"
    );
    let lines: Vec<Said> = echo.said.clone();
    for ((priority, message, line), (times, pause)) in lines.iter().zip([(1, 10), (2, 20), (4, 80)])
    {
        assert_eq!(*priority, Priority::Error);
        assert_eq!(*message, &CONNECTION_NOT_ACCEPTED);
        assert!(
            line.starts_with(&format!(
                "echo: a connection could not be accepted, {times} time(s) in a row: "
            )),
            "{line}"
        );
        assert!(
            line.ends_with(&format!("asked again in {pause} ms")),
            "{line}"
        );
    }
    assert_eq!(FIRST_PAUSE, Duration::from_millis(10));
    drop(exhausted);
    until(&mut event_loop, &mut echo, |echo| {
        echo.connections.len() == 2
    });
    let (priority, _, line) = echo
        .said
        .iter()
        .rev()
        .find(|(_, message, _)| *message == &ACCEPTING_AGAIN)
        .expect("the run's end said");
    assert_eq!(*priority, Priority::Info);
    assert!(
        line.starts_with("echo: accepting again, after ") && line.ends_with(" failure(s) in a row"),
        "{line}"
    );
}

/// What a holder of its own [`Accepting`] keeps: the connections, and the
/// pauses its failures were given.
#[derive(Default)]
struct Held {
    streams: Vec<UnixStream>,
    paused: Vec<Duration>,
}

/// Verifies: REQ-SERVING-2. Technique: fault-injection. Oracle:
/// specification.
///
/// A holder's bounds, as atomos-reactor sets its own (decision 0381): ten
/// connections waiting, one readiness takes four; `EMFILE` injected, the
/// socket pauses for the holder's pause, longer than the test's bound,
/// during which nothing is accepted -- and once a close is told, the
/// waiting client is held within the bound.
fn a_close_ends_a_holder_s_pause_before_its_time_and_its_bound_holds() {
    let directory = directory();
    let path = directory.path().join("held");
    let listener = UnixListener::bind(&path).expect("bound");
    listener.set_nonblocking(true).expect("not waiting");
    let long = Timeout::Answer.duration() * 4;
    let accepting = Accepting::new(listener, "held")
        .at_once(4)
        .pausing(long, long);
    let closing = accepting.closing();
    let mut event_loop = EventLoop::<Held>::new().expect("a loop");
    let token = event_loop
        .handle()
        .insert_source(accepting, |accepted, held: &mut Held| match accepted {
            Accepted::Connection(stream) => held.streams.push(stream),
            Accepted::Refused { pause, .. } => held.paused.push(pause),
            Accepted::Resumed(_) | Accepted::Shut(_) => {}
        })
        .expect("inserted");
    let mut held = Held::default();
    let turned =
        |event_loop: &mut EventLoop<Held>, held: &mut Held, done: &dyn Fn(&Held) -> bool| {
            let deadline = Instant::now() + Timeout::Answer.duration();
            while !done(held) {
                let left = deadline.saturating_duration_since(Instant::now());
                assert!(!left.is_zero(), "not within the answer's bound");
                event_loop.dispatch(Some(left), held).expect("dispatched");
            }
        };
    // A close with nothing paused asks nothing of the holder.
    assert!(!closing.closed());
    let _clients: Vec<UnixStream> = (0..10)
        .map(|_| UnixStream::connect(&path).expect("connected"))
        .collect();
    event_loop
        .dispatch(Some(Timeout::Answer.duration()), &mut held)
        .expect("dispatched");
    assert_eq!(held.streams.len(), 4);
    turned(&mut event_loop, &mut held, &|held| held.streams.len() == 10);
    let mut exhausted = Exhausted::new();
    let _waiting = exhausted.connect(&path);
    turned(&mut event_loop, &mut held, &|held| !held.paused.is_empty());
    assert_eq!(held.paused, [long]);
    drop(exhausted);
    // Paused: a turn accepts nothing, descriptors free or not.
    event_loop
        .dispatch(Some(Duration::ZERO), &mut held)
        .expect("dispatched");
    assert_eq!(held.streams.len(), 10);
    // A close told -- once for two -- and the socket registered again.
    assert!(closing.closed());
    assert!(!closing.closed());
    event_loop.handle().update(token).expect("registered again");
    turned(&mut event_loop, &mut held, &|held| held.streams.len() == 11);
    assert_eq!(held.paused, [long]);
}
