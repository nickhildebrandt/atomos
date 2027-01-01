// SPDX-License-Identifier: Apache-2.0

//! The listener's program against decision 0374 on the one serving core: a
//! connection is attributed by the address the kernel wrote and by nothing
//! else, a peer that is no instance is refused before a byte is read, one
//! connection an instance and sixteen in all are answered at once, every
//! exchange is a source of the one loop -- a silent instance holds no
//! other's, and each ends with its deadline on the loop's clock --, a
//! connection admitted is answered by the issuer or said unanswered where
//! the issuer is not reached, and a failure to accept pauses the socket
//! and never ends the program.

mod common;
#[path = "common/instances.rs"]
mod instances;

use std::cell::Cell;
use std::convert::Infallible;
use std::io::{BufReader, Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use atomos_event_loop::{
    EventLoop, EventSource, Poll, PostAction, Readiness, TimeoutAction, Timer, Token, TokenFactory,
};
use atomos_instance_channel::issuer::LONGEST;
use atomos_instance_channel::{Answer, HEADER, Reason, Refusal};
use atomos_instance_listener::exchange::Exchange;
use atomos_instance_listener::program::{
    EXCHANGE, Listening, STOP_ON, Unattributed, attributed, caps, run, serve,
};
use atomos_instance_listener::relay::{Ended, Fault};
use atomos_journal::message::Message;
use atomos_journal::message::instance_listener::{
    INSTANCE_CONNECTION_LIMITED, INSTANCE_CONNECTION_REFUSED, INSTANCE_EXCHANGE_ENDED,
    INSTANCE_EXCHANGE_ENDED_EARLY, INSTANCE_ISSUER_NOT_REACHED, INSTANCE_LISTENER_FAILED,
    INSTANCE_LISTENER_NOT_HANDED, INSTANCE_SOCKET_FAILED, INSTANCE_SOCKET_NOT_WATCHED,
};
use atomos_journal::message::journal::{ACCEPTING_AGAIN, CONNECTION_NOT_ACCEPTED};
use atomos_journal::notify::Told;
use atomos_journal::{Priority, Recorded, Sending};
use atomos_monotonic::Moved;
use atomos_serving::accepting::{Descriptor, FIRST_PAUSE, Listener, Taken};
use atomos_serving::{Census, ContextId};
use atomos_syscall::event::{self, PollFd, PollFlags};
use atomos_syscall::net::{
    self, AddressFamily, SocketAddrAny, SocketAddrUnix, SocketAddrVsock, SocketType,
};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;
use atomos_varlink::connection::{Connection, Descriptors};

use common::{asked, called, enrolment, enrolment_asked, filled, sent};
use instances::{closed_unanswered, vsock_peer};

/// The instance `cid`, as the census counts it.
fn context(cid: u32) -> ContextId {
    ContextId::from(SocketAddrVsock::new(cid, 1_024))
}

/// The program's state on a loop of the test's own, whose clock only the
/// test moves, and what it said.
struct Program {
    event_loop: EventLoop<Listening>,
    listening: Listening,
    /// The program's census: its clones count in its one table.
    census: Census<ContextId>,
    clock: Rc<Moved>,
    said: Receiver<Recorded>,
    heard: Vec<Recorded>,
}

impl Program {
    /// The program asking the issuer at `issuer`.
    fn new(issuer: &Path) -> Self {
        let clock = Rc::new(Moved::new());
        let event_loop = EventLoop::on(Rc::clone(&clock)).expect("a loop");
        let (sending, said) = mpsc::channel();
        let census = Census::new(caps());
        let listening = Listening::new(
            event_loop.handle(),
            event_loop.stop(),
            census.clone(),
            issuer.to_path_buf(),
            Box::new(Sending(sending)),
        );
        Self {
            event_loop,
            listening,
            census,
            clock,
            said,
            heard: Vec::new(),
        }
    }

    /// A connection of the instance `cid` taken: the test's end of it.
    fn taken(&mut self, cid: u32) -> UnixStream {
        let (instance, connection) = UnixStream::pair().expect("a pair");
        self.listening
            .taken(OwnedFd::from(connection), vsock_peer(cid, 1_024));
        instance
    }

    /// The first context ID from `from` on whose connection the census
    /// admits now, asked of it with the place given back at once.
    fn admitted_from(&self, from: u32) -> u32 {
        (from..=u32::MAX)
            .find(|&cid| self.census.admit(&context(cid), || false).is_ok())
            .expect("an instance the census admits")
    }

    /// One turn of the loop, waiting `wait` at most.
    fn turn(&mut self, wait: Duration) {
        self.event_loop
            .dispatch(Some(wait), &mut self.listening)
            .expect("dispatched");
        self.listening.turned();
    }

    /// What was said so far, by the names of its messages.
    fn names(&mut self) -> Vec<&'static str> {
        self.heard.extend(self.said.try_iter());
        self.heard
            .iter()
            .map(|entry| entry.message.map_or("-", |message| message.name))
            .collect()
    }

    /// The texts said as `message`.
    fn of(&mut self, message: &Message) -> Vec<String> {
        self.names();
        self.heard
            .iter()
            .filter(|entry| entry.message.is_some_and(|said| said.id == message.id))
            .map(|entry| entry.text.clone())
            .collect()
    }

    /// Turns until `message` has been said `count` times, within an
    /// answer's bound.
    fn until(&mut self, message: &Message, count: usize) {
        let bound = Instant::now() + Timeout::Answer.duration();
        while self.of(message).len() < count {
            assert!(
                Instant::now() < bound,
                "{}: {:?}",
                message.name,
                self.names()
            );
            self.turn(Timeout::Answer.duration() / 8);
        }
    }

    /// Turns until `stream` has something to read, within an answer's
    /// bound.
    fn until_readable(&mut self, stream: &UnixStream) {
        let bound = Instant::now() + Timeout::Answer.duration();
        while !readable(stream) {
            assert!(Instant::now() < bound, "nothing came: {:?}", self.names());
            self.turn(Timeout::Answer.duration() / 8);
        }
    }
}

/// Whether `instance` has something to read now.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn readable(instance: &UnixStream) -> bool {
    let mut polled = [PollFd::new(instance, PollFlags::IN)];
    event::poll(&mut polled, Some(&Timespec::from(Duration::ZERO))) == Ok(1)
}

/// An issuer the test stands in for at `path`: each connection answered
/// on a thread of its own, its one call refused -- what it asked sent to
/// the receiver.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn refusing_issuer(path: &Path) -> Receiver<common::Asked> {
    let listener = UnixListener::bind(path).expect("the issuer's socket");
    let (heard, asked_calls) = mpsc::channel();
    std::thread::spawn(move || {
        loop {
            let Ok((stream, _)) = listener.accept() else {
                return;
            };
            let heard = heard.clone();
            std::thread::spawn(move || {
                let mut reading = BufReader::new(stream.try_clone().expect("a second"));
                let Some(call) = called(&mut reading) else {
                    return;
                };
                let _ = heard.send(asked(&call));
                let mut writing = stream;
                let _ = writing.write_all(&sent(
                    r#"{"error":"de.ts13.atomos.InstanceIssuer.Refused","parameters":{"reason":"admission"}}"#,
                ));
            });
        }
    });
    asked_calls
}

/// Verifies: REQ-IDENTITY-310. Technique: partition. Oracle: specification.
#[test]
fn a_connection_is_an_instance_s_only_by_the_context_id_the_kernel_wrote_above_the_host_s() {
    let cid = |peer| attributed(peer).map(ContextId::cid);
    assert_eq!(
        cid(vsock_peer(2_145_716_117, 3_095_004_655)),
        Ok(2_145_716_117)
    );
    assert_eq!(cid(vsock_peer(3, 1024)), Ok(3));
    for context in [0, 1, 2, u32::MAX] {
        assert_eq!(
            cid(vsock_peer(context, 1024)),
            Err(Unattributed::Context { cid: context })
        );
    }
    // An address of another family, and one cut short of `sockaddr_vm`.
    let unix = SocketAddrAny::read(&[1, 0, b'/', b'x', 0]).expect("short");
    assert_eq!(cid(unix), Err(Unattributed::Family));
    let mut cut = AddressFamily::VSOCK.raw().to_ne_bytes().to_vec();
    cut.extend_from_slice(&[0; 13]);
    assert_eq!(
        cid(SocketAddrAny::read(&cut).expect("short")),
        Err(Unattributed::Family)
    );
}

/// Verifies: REQ-IDENTITY-310. Technique: boundary, state-transition. Oracle: specification.
///
/// One connection an instance, sixteen in all, counted in the one core's
/// census by the context ID: a second connection of an instance, from
/// another port, and a seventeenth are closed unread and said -- and the
/// breaker of both bounds: once the first instance's exchange ended, its
/// place is given back and the seventeenth is admitted.
///
/// The census counts an instance in two rows of counters its keyed hashes
/// choose (a count-min table): an instance both of whose counters other
/// instances hold is refused as though it held its connection, at worst
/// (15/1024)^2 of an admission with fifteen others held. The test takes
/// instances the census admits as it stands, asked first, so that its
/// result is the same at every run whatever the keys drawn.
#[test]
fn an_instance_has_one_connection_answered_at_once_and_the_node_sixteen() {
    let directory = atomos_testkit::shallow::directory("instance-census").expect("a directory");
    let issuer = directory.path().join("issuer");
    let _queue = UnixListener::bind(&issuer).expect("the issuer's socket");
    let mut program = Program::new(&issuer);
    let first = program.taken(3);
    let (second, connection) = UnixStream::pair().expect("a pair");
    program
        .listening
        .taken(OwnedFd::from(connection), vsock_peer(3, 2_048));
    assert!(closed_unanswered(second), "a second of one instance");
    let mut next = 4;
    let held: Vec<UnixStream> = (0..15)
        .map(|_| {
            let cid = program.admitted_from(next);
            next = cid + 1;
            program.taken(cid)
        })
        .collect();
    let seventeenth = program.taken(1_000);
    assert!(closed_unanswered(seventeenth), "a seventeenth");
    assert_eq!(
        program.of(&INSTANCE_CONNECTION_LIMITED),
        [
            "the instance 3 is refused a connection: the context ID is counted at the most connections allowed, 1",
            "the instance 1000 is refused a connection: the service holds its most connections, 16",
        ]
    );
    // The first instance closes: its exchange ends, its place given back.
    drop(first);
    program.until(&INSTANCE_EXCHANGE_ENDED, 1);
    assert_eq!(
        program.of(&INSTANCE_EXCHANGE_ENDED),
        ["the instance 3's exchange ended: Closed"]
    );
    let cid = program.admitted_from(1_000);
    let _admitted = program.taken(cid);
    assert_eq!(program.of(&INSTANCE_CONNECTION_LIMITED).len(), 2);
    drop(held);
}

/// Verifies: REQ-IDENTITY-310. Technique: scenario. Oracle: specification.
#[test]
fn an_admitted_connection_is_answered_by_the_issuer_and_one_it_cannot_reach_is_said() {
    // The listener connects to the issuer's socket by its path (§5d rule 31).
    let directory = atomos_testkit::shallow::directory("instance-answer").expect("a directory");
    let path = directory.path().join("instance-channel");
    let asked_calls = refusing_issuer(&path);
    let mut program = Program::new(&path);
    let mut instance = program.taken(7);
    instance.write_all(&enrolment().encoded()).expect("sent");
    program.until(&INSTANCE_EXCHANGE_ENDED, 1);
    assert_eq!(
        asked_calls
            .recv_timeout(Timeout::Answer.duration())
            .expect("asked"),
        enrolment_asked(7)
    );
    let mut heard = Vec::new();
    instance.read_to_end(&mut heard).expect("the answer");
    assert_eq!(
        Answer::read(&heard),
        Ok(Answer::Refusal(Refusal {
            reason: Reason::Admission
        }))
    );
    assert_eq!(
        program.of(&INSTANCE_EXCHANGE_ENDED),
        ["the instance 7's exchange ended: Answered"]
    );
    // A request that is no frame: the exchange ends early, and says why.
    let mut instance = program.taken(8);
    instance
        .write_all(b"SSH-2.0-OpenSSH_10.0\r\n")
        .expect("sent");
    program.until(&INSTANCE_EXCHANGE_ENDED_EARLY, 1);
    assert!(
        program.of(&INSTANCE_EXCHANGE_ENDED_EARLY)[0]
            .starts_with("the instance 8's exchange ended early: the instance sent no request"),
        "{:?}",
        program.names()
    );
    // No issuer there.
    let mut elsewhere = Program::new(&directory.path().join("none"));
    let unanswered = elsewhere.taken(9);
    assert!(closed_unanswered(unanswered));
    // An issuer whose queue of connections is full: not reached, and the
    // listener does not wait for room.
    let full = net::socket(AddressFamily::UNIX, SocketType::STREAM, None).expect("made");
    let at = directory.path().join("full");
    net::bind(&full, &SocketAddrUnix::new(&at).expect("short")).expect("bound");
    net::listen(&full, 0).expect("listening");
    let _queued = UnixStream::connect(&at).expect("the one connection it queues");
    let mut queued = Program::new(&at);
    let unanswered = queued.taken(10);
    assert!(closed_unanswered(unanswered));
    for (program, cid) in [(&mut elsewhere, 9), (&mut queued, 10)] {
        let said = program.of(&INSTANCE_ISSUER_NOT_REACHED);
        assert_eq!(said.len(), 1);
        assert!(
            said[0].starts_with(&format!(
                "the instance {cid} is not answered: the issuer at"
            )),
            "{said:?}"
        );
    }
}

/// Verifies: REQ-IDENTITY-310, REQ-IDENTITY-330. Technique: scenario. Oracle:
/// specification.
///
/// An instance that sends a part of its request's header and stops -- its
/// connection readable, the rest never coming, where a step that waited
/// for a whole header would hold the one thread -- holds no other from its
/// answer: the second instance's exchange is answered while the first's
/// waits. The breaker, the fault laid into the span: the stalled instance
/// was held all the while -- its connection open and unanswered, and its
/// place in the census held, so that a second connection of it is refused.
#[test]
fn a_silent_instance_holds_no_other_from_its_answer() {
    let directory = atomos_testkit::shallow::directory("instance-silent").expect("a directory");
    let path = directory.path().join("issuer");
    let asked_calls = refusing_issuer(&path);
    let mut program = Program::new(&path);
    let mut silent = program.taken(3);
    silent
        .write_all(&enrolment().encoded()[..HEADER / 2])
        .expect("a part of a header");
    let cid = program.admitted_from(4);
    let mut speaking = program.taken(cid);
    speaking.write_all(&enrolment().encoded()).expect("sent");
    program.until(&INSTANCE_EXCHANGE_ENDED, 1);
    assert_eq!(
        asked_calls
            .recv_timeout(Timeout::Answer.duration())
            .expect("asked"),
        enrolment_asked(cid.into())
    );
    let mut answer = Vec::new();
    speaking.read_to_end(&mut answer).expect("the answer");
    assert!(Answer::read(&answer).is_ok());
    assert_eq!(
        program.of(&INSTANCE_EXCHANGE_ENDED),
        [format!("the instance {cid}'s exchange ended: Answered")]
    );
    // The breaker: the silent one is held, unanswered, its place taken.
    assert!(!readable(&silent), "the silent instance was answered");
    let again = program.taken(3);
    assert!(closed_unanswered(again));
    assert_eq!(program.of(&INSTANCE_CONNECTION_LIMITED).len(), 1);
    assert_eq!(
        program.of(&INSTANCE_EXCHANGE_ENDED_EARLY),
        Vec::<String>::new()
    );
    drop(silent);
}

/// Verifies: REQ-IDENTITY-310. Technique: boundary. Oracle: specification.
///
/// An exchange ends with its deadline on the loop's clock -- not a
/// nanosecond before it, and at it -- whatever it waits for: an instance
/// that sends nothing, and an issuer that never answers; each said with
/// whom it waited for, and the instance's place given back.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn an_exchange_ends_with_its_deadline_whatever_it_waits_for() {
    let directory = atomos_testkit::shallow::directory("instance-late").expect("a directory");
    let path = directory.path().join("issuer");
    let issuer = UnixListener::bind(&path).expect("the issuer's socket");
    let mut program = Program::new(&path);
    let silent = program.taken(5);
    program.turn(Duration::ZERO);
    program.clock.advance(
        EXCHANGE
            .checked_sub(Moved::LEAST_STEP)
            .expect("thirty seconds"),
    );
    program.turn(Duration::ZERO);
    assert_eq!(
        program.of(&INSTANCE_EXCHANGE_ENDED_EARLY),
        Vec::<String>::new()
    );
    program.clock.advance(Moved::LEAST_STEP);
    program.until(&INSTANCE_EXCHANGE_ENDED_EARLY, 1);
    assert!(closed_unanswered(silent));
    // Its issuer's connection, closed with it.
    let (gone, _) = issuer.accept().expect("the first exchange's connection");
    assert!(closed_unanswered(gone));
    // The issuer reads the call and never answers.
    let mut asking = program.taken(5);
    asking.write_all(&enrolment().encoded()).expect("sent");
    let (stream, _) = issuer.accept().expect("the listener's connection");
    program.until_readable(&stream);
    let mut reading = BufReader::new(stream);
    assert_eq!(
        asked(&called(&mut reading).expect("the call")),
        enrolment_asked(5)
    );
    program.clock.advance(EXCHANGE);
    program.until(&INSTANCE_EXCHANGE_ENDED_EARLY, 2);
    let said = program.of(&INSTANCE_EXCHANGE_ENDED_EARLY);
    assert!(
        said[0].ends_with("its deadline passed while it waited for the instance"),
        "{said:?}"
    );
    assert!(
        said[1].ends_with("its deadline passed while it waited for the issuer"),
        "{said:?}"
    );
    assert!(closed_unanswered(asking));
    // Both places given back.
    let _again = program.taken(5);
    assert_eq!(
        program.of(&INSTANCE_CONNECTION_LIMITED),
        Vec::<String>::new()
    );
}

/// Verifies: REQ-IDENTITY-310. Technique: state-transition. Oracle:
/// specification.
///
/// The side an exchange does not wait for is watched for its hang-up: an
/// instance gone while its issuer is asked, and an issuer gone while its
/// instance is awaited, end the exchange at once, said -- each a Unix
/// socket here, whose peer's close the kernel reports as a hang-up; a
/// vsock guest's close it reports as its shutdown alone, and the exchange
/// module says what comes of that.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn a_side_that_hangs_up_out_of_its_turn_ends_the_exchange() {
    let directory = atomos_testkit::shallow::directory("instance-hung").expect("a directory");
    let path = directory.path().join("issuer");
    let issuer = UnixListener::bind(&path).expect("the issuer's socket");
    let mut program = Program::new(&path);
    let mut instance = program.taken(6);
    instance.write_all(&enrolment().encoded()).expect("sent");
    let (stream, _) = issuer.accept().expect("the listener's connection");
    program.until_readable(&stream);
    let mut reading = BufReader::new(stream);
    assert!(called(&mut reading).is_some(), "the call");
    // Shut, then closed: a child another test of this program forks holds
    // a copy of every descriptor until it executes its program, and a copy
    // keeps the peer open; shutdown(2) ends it whatever holds one.
    net::shutdown(&instance, net::Shutdown::Both).expect("the instance shut");
    drop(instance);
    program.until(&INSTANCE_EXCHANGE_ENDED_EARLY, 1);
    // The issuer goes while the instance is awaited.
    let silent = program.taken(7);
    let (stream, _) = issuer.accept().expect("the listener's connection");
    net::shutdown(&stream, net::Shutdown::Both).expect("the issuer shut");
    drop(stream);
    program.until(&INSTANCE_EXCHANGE_ENDED_EARLY, 2);
    let said = program.of(&INSTANCE_EXCHANGE_ENDED_EARLY);
    assert!(
        said[0].ends_with("the instance hung up before its turn"),
        "{said:?}"
    );
    assert!(
        said[1].ends_with("the issuer hung up before its turn"),
        "{said:?}"
    );
    assert!(closed_unanswered(silent));
    drop(reading);
}

/// A listening socket whose `accept(2)` fails for want of a descriptor as
/// often as the test says first, and then accepts as the core's own does:
/// each connection as from the instance the test names, where it names
/// one.
struct Starved {
    socket: Descriptor,
    failures: Cell<usize>,
    instance: Option<u32>,
    /// Whether a failure makes the socket one the loop cannot watch.
    unwatched_once_failed: bool,
    /// Where it is set, the socket is `/dev/null` to the loop, a
    /// descriptor epoll will not watch. Read and written with `Relaxed`:
    /// the flag orders nothing else, and the thread that sets it is the
    /// one whose loop reads it.
    refused: Arc<AtomicBool>,
    unwatchable: std::fs::File,
}

impl Starved {
    /// A socket at `path`, which does not wait, failing `failures` times
    /// first for want of a descriptor; and a copy of its descriptor for the
    /// test to shut.
    fn bound(path: &Path, failures: usize) -> (Self, OwnedFd) {
        let listener = UnixListener::bind(path).expect("bound");
        listener.set_nonblocking(true).expect("not waiting");
        let copy = OwnedFd::from(listener.try_clone().expect("a copy"));
        (
            Self {
                socket: Descriptor(OwnedFd::from(listener)),
                failures: Cell::new(failures),
                instance: None,
                unwatched_once_failed: false,
                refused: Arc::new(AtomicBool::new(false)),
                unwatchable: std::fs::File::open("/dev/null").expect("/dev/null"),
            },
            copy,
        )
    }

    /// Each connection handed as from the instance `cid`, by the address
    /// the kernel writes for a vsock peer.
    fn handing_as(mut self, cid: u32) -> Self {
        self.instance = Some(cid);
        self
    }

    /// The socket made one the loop cannot watch at its first failure, as
    /// the failure pauses it.
    fn unwatched_once_failed(mut self) -> Self {
        self.unwatched_once_failed = true;
        self
    }

    /// What, set, makes the socket one the loop cannot watch.
    fn refusal(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.refused)
    }
}

impl AsFd for Starved {
    fn as_fd(&self) -> BorrowedFd<'_> {
        // Ordering: Relaxed -- the flag orders nothing else, and the thread
        // that sets it is the one whose loop reads it
        if self.refused.load(Ordering::Relaxed) {
            self.unwatchable.as_fd()
        } else {
            self.socket.as_fd()
        }
    }
}

impl Listener for Starved {
    type Stream = Taken;

    fn accept_stream(&self) -> std::io::Result<Option<Taken>> {
        if let Some(left) = self.failures.get().checked_sub(1) {
            self.failures.set(left);
            if self.unwatched_once_failed {
                // Ordering: Relaxed -- the flag orders nothing else, and the thread
                // that sets it is the one whose loop reads it
                self.refused.store(true, Ordering::Relaxed);
            }
            return Err(Errno::MFILE.into());
        }
        let taken = self.socket.accept_stream()?;
        Ok(taken.map(|Taken { socket, peer }| Taken {
            socket,
            peer: self.instance.map_or(peer, |cid| vsock_peer(cid, 1_024)),
        }))
    }
}

/// The program served on `listener` on a thread of its own, asking the
/// issuer at `issuer`, until `connected` -- run as it starts -- has done,
/// and then until the test shuts the socket by `copy`: its status, what it
/// said, and what it told systemd.
fn served_until_shut(
    listener: Starved,
    copy: &OwnedFd,
    issuer: &Path,
    connected: impl FnOnce(),
) -> (u8, Vec<Recorded>, Vec<String>) {
    let (sending, said) = mpsc::channel::<Recorded>();
    let issuer = issuer.to_path_buf();
    let told = Told::default();
    let mut supervisor = told.clone();
    let program = std::thread::spawn(move || {
        serve(
            listener,
            &issuer,
            &[],
            Box::new(Sending(sending)),
            &mut supervisor,
        )
    });
    connected();
    net::shutdown(copy, net::Shutdown::Read).expect("shut");
    let status = program.join().expect("the program");
    (status, said.try_iter().collect(), told.states())
}

/// The names of what `entries` said.
fn named(entries: &[Recorded]) -> Vec<&'static str> {
    entries
        .iter()
        .map(|entry| entry.message.map_or("-", |message| message.name))
        .collect()
}

/// Verifies: REQ-IDENTITY-330, REQ-SERVING-2. Technique: fault-injection,
/// partition. Oracle: specification.
///
/// A listener out of descriptors goes on: three failures to accept in a
/// row pause its socket, said at the first and the second -- at each
/// doubling, never at each try: the third is counted and not said --, and
/// the connection that waited is accepted after them, the run's end said,
/// its exchange inserted into the loop as it is accepted and answered by
/// the issuer. The breaker, the end beside it: the socket shut ends the
/// program with status 1, said -- the old exit, which the listener before
/// this block took at the first want of a descriptor, and takes now only
/// once its socket accepts no more.
#[test]
fn a_listener_out_of_descriptors_pauses_and_goes_on() {
    let directory = atomos_testkit::shallow::directory("instance-starved").expect("a directory");
    let path = directory.path().join("listening");
    let issuer = directory.path().join("issuer");
    let asked_calls = refusing_issuer(&issuer);
    let (starved, copy) = Starved::bound(&path, 3);
    let (status, entries, told) = served_until_shut(starved.handing_as(7), &copy, &issuer, || {
        let mut caller = UnixStream::connect(&path).expect("connected");
        caller.write_all(&enrolment().encoded()).expect("sent");
        let mut heard = Vec::new();
        caller.read_to_end(&mut heard).expect("the answer");
        assert_eq!(
            Answer::read(&heard),
            Ok(Answer::Refusal(Refusal {
                reason: Reason::Admission
            }))
        );
    });
    assert_eq!(status, 1);
    assert_eq!(
        named(&entries),
        [
            CONNECTION_NOT_ACCEPTED.name,
            CONNECTION_NOT_ACCEPTED.name,
            ACCEPTING_AGAIN.name,
            INSTANCE_EXCHANGE_ENDED.name,
            INSTANCE_SOCKET_FAILED.name,
        ]
    );
    assert!(
        entries[0].text.contains("Too many open files"),
        "{}",
        entries[0].text
    );
    assert!(
        entries[2].text.ends_with("after 3 failure(s) in a row"),
        "{}",
        entries[2].text
    );
    assert_eq!(entries[3].text, "the instance 7's exchange ended: Answered");
    assert_eq!(
        entries[4].text,
        "the listener ends: the instance channel's socket: the socket was shut for reading, \
         and accepts no connection any more"
    );
    assert_eq!(told, ["READY=1", "STOPPING=1"]);
    assert_eq!(
        asked_calls
            .recv_timeout(Timeout::Answer.duration())
            .expect("asked"),
        enrolment_asked(7)
    );
}

/// Verifies: REQ-IDENTITY-330, REQ-SERVING-2. Technique: state-transition.
/// Oracle: specification.
///
/// A pause after a failure to accept ends as soon as an exchange's
/// connection closed, a descriptor free again, not at its timer: on a
/// clock the test does not move, the waiting connection is accepted once
/// an exchange ended -- and, the breaker, not before.
#[test]
fn a_closed_exchange_ends_the_socket_s_pause_before_its_timer() {
    let directory = atomos_testkit::shallow::directory("instance-freed").expect("a directory");
    let issuer = directory.path().join("issuer");
    let _queue = UnixListener::bind(&issuer).expect("the issuer's socket");
    let path = directory.path().join("listening");
    let (starved, _copy) = Starved::bound(&path, 1);
    let mut program = Program::new(&issuer);
    program.listening.listen(starved).expect("listening");
    let held = program.taken(3);
    let caller = UnixStream::connect(&path).expect("connected");
    program.until(&CONNECTION_NOT_ACCEPTED, 1);
    for _ in 0..4 {
        program.turn(Duration::ZERO);
    }
    assert!(
        program.of(&INSTANCE_CONNECTION_REFUSED).is_empty(),
        "accepted within its pause"
    );
    drop(held);
    program.until(&INSTANCE_CONNECTION_REFUSED, 1);
    assert_eq!(program.of(&INSTANCE_EXCHANGE_ENDED).len(), 1);
    assert!(closed_unanswered(caller));
    assert_eq!(program.listening.status(), 0);
}

/// The listener's end of a connection to an issuer, as the program makes
/// it -- a connection that does not wait, and a second descriptor of its
/// socket for the loop -- and the issuer's end.
fn issuer_ends() -> ((Connection, OwnedFd), UnixStream) {
    let (listener_end, issuer_end) = UnixStream::pair().expect("a pair");
    listener_end.set_nonblocking(true).expect("not waiting");
    let watched = OwnedFd::from(listener_end.try_clone().expect("a second descriptor"));
    (
        (
            Connection::new(listener_end, LONGEST, Descriptors::Refused),
            watched,
        ),
        issuer_end,
    )
}

/// Verifies: REQ-IDENTITY-330. Technique: state-transition,
/// fault-injection. Oracle: specification.
///
/// An exchange registered again waits as it waited, and goes on to its
/// answer; an exchange whose socket the kernel will not watch -- the
/// instance's, or the issuer's -- is refused by the loop as it is
/// inserted, and gives its instance's place back.
#[test]
fn an_exchange_registered_again_goes_on_and_one_the_kernel_will_not_watch_is_refused() {
    let census = Census::<ContextId>::new(caps());
    let place = |cid| census.admit(&context(cid), || false).expect("a place");
    let mut event_loop = EventLoop::<Vec<Result<Ended, Fault>>>::new().expect("a loop");
    let handle = event_loop.handle();
    let (mut instance, instance_end) = UnixStream::pair().expect("a pair");
    instance_end.set_nonblocking(true).expect("not waiting");
    let (asking, issuer_end) = issuer_ends();
    let exchange = Exchange::new(OwnedFd::from(instance_end), 3, asking, place(3), EXCHANGE);
    let token = handle
        .insert_source(exchange, |ended, seen: &mut Vec<Result<Ended, Fault>>| {
            seen.push(ended);
        })
        .expect("inserted");
    handle.update(token).expect("registered again");
    instance.write_all(&enrolment().encoded()).expect("sent");
    let mut seen = Vec::new();
    event_loop
        .dispatch(Some(Timeout::Answer.duration()), &mut seen)
        .expect("dispatched");
    let mut reading = BufReader::new(issuer_end.try_clone().expect("a second descriptor"));
    assert_eq!(
        asked(&called(&mut reading).expect("the call")),
        enrolment_asked(3)
    );
    (&issuer_end)
        .write_all(&sent(
            r#"{"error":"de.ts13.atomos.InstanceIssuer.Refused","parameters":{"reason":"admission"}}"#,
        ))
        .expect("answered");
    let bound = Instant::now() + Timeout::Answer.duration();
    while seen.is_empty() {
        assert!(Instant::now() < bound, "no end");
        event_loop
            .dispatch(Some(Timeout::Answer.duration() / 8), &mut seen)
            .expect("dispatched");
    }
    assert!(matches!(seen.as_slice(), [Ok(Ended::Answered)]), "{seen:?}");
    // Each socket the kernel will not watch: `/dev/null` for it.
    let null = || OwnedFd::from(std::fs::File::open("/dev/null").expect("/dev/null"));
    let ((asking, _), _issuer) = issuer_ends();
    let unwatched_instance = Exchange::new(null(), 4, (asking, null()), place(4), EXCHANGE);
    let (_instance, instance_end) = UnixStream::pair().expect("a pair");
    let ((asking, _), _issuer) = issuer_ends();
    let unwatched_issuer = Exchange::new(
        OwnedFd::from(instance_end),
        5,
        (asking, null()),
        place(5),
        EXCHANGE,
    );
    for exchange in [unwatched_instance, unwatched_issuer] {
        assert!(handle.insert_source(exchange, |_, _| {}).is_err());
    }
    // Every place given back: each instance admitted again.
    for cid in [3, 4, 5] {
        drop(place(cid));
    }
}

/// Verifies: REQ-IDENTITY-310. Technique: boundary. Oracle: specification.
///
/// An answer the instance's connection has no room for waits in the loop,
/// the connection watched for room, and is sent once the instance reads:
/// whole, after what filled the connection. The breaker: while the room
/// wants, the exchange has not ended.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn an_answer_the_instance_has_no_room_for_is_sent_once_it_reads() {
    let directory = atomos_testkit::shallow::directory("instance-room").expect("a directory");
    let path = directory.path().join("issuer");
    let issuer = UnixListener::bind(&path).expect("the issuer's socket");
    let mut program = Program::new(&path);
    let (mut instance, connection) = UnixStream::pair().expect("a pair");
    let room = filled(&connection);
    program
        .listening
        .taken(OwnedFd::from(connection), vsock_peer(7, 1_024));
    instance.write_all(&enrolment().encoded()).expect("sent");
    let (stream, _) = issuer.accept().expect("the listener's connection");
    program.until_readable(&stream);
    let mut reading = BufReader::new(stream.try_clone().expect("a second descriptor"));
    assert_eq!(
        asked(&called(&mut reading).expect("the call")),
        enrolment_asked(7)
    );
    (&stream)
        .write_all(&sent(
            r#"{"error":"de.ts13.atomos.InstanceIssuer.Refused","parameters":{"reason":"admission"}}"#,
        ))
        .expect("answered");
    // The reply is there to read: these turns read it and try the answer.
    for _ in 0..4 {
        program.turn(Duration::ZERO);
    }
    assert!(
        program.of(&INSTANCE_EXCHANGE_ENDED).is_empty()
            && program.of(&INSTANCE_EXCHANGE_ENDED_EARLY).is_empty(),
        "ended with no room: {:?}",
        program.names()
    );
    let mut what_filled = vec![0; room];
    instance
        .read_exact(&mut what_filled)
        .expect("what filled it");
    program.until(&INSTANCE_EXCHANGE_ENDED, 1);
    let mut heard = Vec::new();
    instance.read_to_end(&mut heard).expect("the answer");
    assert_eq!(
        Answer::read(&heard),
        Ok(Answer::Refusal(Refusal {
            reason: Reason::Admission
        }))
    );
    assert_eq!(
        program.of(&INSTANCE_EXCHANGE_ENDED),
        ["the instance 7's exchange ended: Answered"]
    );
}

/// An exchange in a source of the test's own beside a timer of the
/// source's, as a source made of others holds it: each event handed to
/// both, each part telling its own.
struct Beside {
    exchange: Exchange,
    timer: Timer,
    /// Whether the timer fired.
    fired: Rc<Cell<bool>>,
}

impl EventSource for Beside {
    type Event = Result<Ended, Fault>;
    type Ret = ();
    type Error = Infallible;

    fn process_events<F>(
        &mut self,
        readiness: Readiness,
        token: Token,
        mut callback: F,
    ) -> Result<PostAction, Infallible>
    where
        F: FnMut(Result<Ended, Fault>),
    {
        self.timer.process_events(readiness, token, |_| {
            self.fired.set(true);
            TimeoutAction::Drop
        })?;
        self.exchange
            .process_events(readiness, token, &mut callback)
    }

    fn register(
        &mut self,
        poll: &mut Poll,
        tokens: &mut TokenFactory,
    ) -> Result<(), atomos_event_loop::Error> {
        self.exchange.register(poll, tokens)?;
        self.timer.register(poll, tokens)
    }

    fn reregister(
        &mut self,
        poll: &mut Poll,
        tokens: &mut TokenFactory,
    ) -> Result<(), atomos_event_loop::Error> {
        self.register(poll, tokens)
    }

    fn unregister(&mut self, poll: &mut Poll) -> Result<(), atomos_event_loop::Error> {
        self.exchange.unregister(poll)?;
        self.timer.unregister(poll)
    }
}

/// Verifies: REQ-IDENTITY-330. Technique: state-transition. Oracle:
/// specification.
///
/// An event that is none of an exchange's -- another part's of a source
/// that holds it -- leaves the exchange as it was: not ended, and going on
/// to its call once its instance sends.
#[test]
fn an_event_that_is_none_of_an_exchange_s_leaves_it_as_it_was() {
    let census = Census::<ContextId>::new(caps());
    let place = census.admit(&context(3), || false).expect("a place");
    let mut event_loop = EventLoop::<Vec<Result<Ended, Fault>>>::new().expect("a loop");
    let (mut instance, instance_end) = UnixStream::pair().expect("a pair");
    instance_end.set_nonblocking(true).expect("not waiting");
    let (asking, issuer_end) = issuer_ends();
    let fired = Rc::new(Cell::new(false));
    let beside = Beside {
        exchange: Exchange::new(OwnedFd::from(instance_end), 3, asking, place, EXCHANGE),
        timer: Timer::from_duration(Duration::ZERO),
        fired: Rc::clone(&fired),
    };
    event_loop
        .handle()
        .insert_source(beside, |ended, seen: &mut Vec<Result<Ended, Fault>>| {
            seen.push(ended);
        })
        .expect("inserted");
    let mut seen = Vec::new();
    event_loop
        .dispatch(Some(Timeout::Answer.duration()), &mut seen)
        .expect("dispatched");
    assert!(fired.get(), "the other part's event");
    assert!(seen.is_empty(), "{seen:?}");
    instance.write_all(&enrolment().encoded()).expect("sent");
    event_loop
        .dispatch(Some(Timeout::Answer.duration()), &mut seen)
        .expect("dispatched");
    let mut reading = BufReader::new(issuer_end);
    assert_eq!(
        asked(&called(&mut reading).expect("the call")),
        enrolment_asked(3)
    );
    assert!(seen.is_empty(), "{seen:?}");
}

/// Verifies: REQ-IDENTITY-330. Technique: fault-injection. Oracle:
/// specification.
///
/// A socket the kernel will not watch anew, once a closed exchange freed
/// its pause, is said at the warning level, never passed over in silence,
/// and its pause stands to its own end: then the socket is watched again,
/// and the connection that waited is taken.
#[test]
fn a_socket_the_kernel_will_not_watch_anew_is_said_and_its_pause_runs_out() {
    let directory = atomos_testkit::shallow::directory("instance-unwatched").expect("a directory");
    let issuer = directory.path().join("issuer");
    let _queue = UnixListener::bind(&issuer).expect("the issuer's socket");
    let path = directory.path().join("listening");
    let (starved, _copy) = Starved::bound(&path, 1);
    let refused = starved.refusal();
    let mut program = Program::new(&issuer);
    program.listening.listen(starved).expect("listening");
    let held = program.taken(3);
    let caller = UnixStream::connect(&path).expect("connected");
    program.until(&CONNECTION_NOT_ACCEPTED, 1);
    // Ordering: Relaxed -- the flag orders nothing else, and the thread
    // that sets it is the one whose loop reads it
    refused.store(true, Ordering::Relaxed);
    drop(held);
    program.until(&INSTANCE_SOCKET_NOT_WATCHED, 1);
    let said: Vec<(Priority, String)> = program
        .heard
        .iter()
        .filter(|entry| {
            entry
                .message
                .is_some_and(|message| message.id == INSTANCE_SOCKET_NOT_WATCHED.id)
        })
        .map(|entry| (entry.priority, entry.text.clone()))
        .collect();
    assert_eq!(said.len(), 1);
    assert_eq!(said[0].0, Priority::Warning);
    assert!(
        said[0]
            .1
            .starts_with("the instance channel's socket could not be watched anew: "),
        "{said:?}"
    );
    assert_eq!(
        program.of(&INSTANCE_CONNECTION_REFUSED),
        Vec::<String>::new(),
        "accepted within its pause"
    );
    // Its own end: the socket watched again, the waiting caller taken.
    // Ordering: Relaxed -- the flag orders nothing else, and the thread
    // that sets it is the one whose loop reads it
    refused.store(false, Ordering::Relaxed);
    program.clock.advance(FIRST_PAUSE);
    program.until(&INSTANCE_CONNECTION_REFUSED, 1);
    assert!(closed_unanswered(caller));
}

/// A listener the loop cannot wait on: `/dev/null`, which epoll refuses.
struct Unwatchable(std::fs::File);

impl AsFd for Unwatchable {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl Listener for Unwatchable {
    type Stream = Taken;

    fn accept_stream(&self) -> std::io::Result<Option<Taken>> {
        Ok(None)
    }
}

/// Verifies: REQ-IDENTITY-330. Technique: partition. Oracle: specification.
///
/// What ends the program with status 1, each said: no socket handed, a
/// loop that cannot be made (stop signals in a process of more than one
/// thread), a socket the loop cannot wait on, and a loop that fails
/// mid-run (a socket the kernel will not watch anew as a failed accept
/// pauses it); and an exchange the loop cannot wait on ends early alone.
#[test]
fn the_program_ends_where_it_cannot_listen_and_says_why() {
    let directory = atomos_testkit::shallow::directory("instance-unmade").expect("a directory");
    let issuer = directory.path().join("never-asked");
    let ended = |listen: &dyn Fn(Box<Sending>) -> u8| {
        let (sending, said) = mpsc::channel::<Recorded>();
        let status = listen(Box::new(Sending(sending)));
        let said: Vec<(&str, String)> = said
            .try_iter()
            .map(|entry| {
                (
                    entry.message.map_or("-", |message| message.name),
                    entry.text,
                )
            })
            .collect();
        (status, said)
    };
    let (status, said) = ended(&|journal| run(None, &issuer, &[], journal, &mut Told::default()));
    assert_eq!(status, 1);
    assert_eq!(said[0].0, INSTANCE_LISTENER_NOT_HANDED.name);
    // Another thread runs beside the test's: no stop signal's source can
    // be made.
    let (beside, ending) = mpsc::channel::<()>();
    let other = std::thread::spawn(move || ending.recv().is_err());
    let (listener, _copy) = Starved::bound(&directory.path().join("first"), 0);
    let listener = Cell::new(Some(listener));
    let (status, said) = ended(&|journal| {
        let listener = listener.take().expect("once");
        serve(listener, &issuer, &STOP_ON, journal, &mut Told::default())
    });
    drop(beside);
    assert!(other.join().expect("the other thread"));
    assert_eq!(status, 1);
    assert_eq!(said[0].0, INSTANCE_LISTENER_FAILED.name);
    assert!(
        said[0].1.starts_with("its loop could not be made"),
        "{said:?}"
    );
    let unwatchable = Cell::new(Some(Unwatchable(
        std::fs::File::open("/dev/null").expect("/dev/null"),
    )));
    let (status, said) = ended(&|journal| {
        let listener = unwatchable.take().expect("once");
        assert!(listener.accept_stream().is_ok_and(|none| none.is_none()));
        serve(listener, &issuer, &[], journal, &mut Told::default())
    });
    assert_eq!(status, 1);
    assert_eq!(said[0].0, INSTANCE_LISTENER_FAILED.name);
    assert!(
        said[0]
            .1
            .starts_with("its loop could not wait on its socket"),
        "{said:?}"
    );
    // A socket the kernel will not watch anew as a failed accept pauses
    // it: the loop fails mid-run, and the program ends with it.
    let path = directory.path().join("second");
    let (failing, _copy) = Starved::bound(&path, 1);
    let failing = Cell::new(Some(failing.unwatched_once_failed()));
    let (status, said) = ended(&|journal| {
        let _caller = UnixStream::connect(&path).expect("connected");
        let listener = failing.take().expect("once");
        serve(listener, &issuer, &[], journal, &mut Told::default())
    });
    assert_eq!(status, 1);
    assert_eq!(
        said.iter().map(|(name, _)| *name).collect::<Vec<_>>(),
        [CONNECTION_NOT_ACCEPTED.name, INSTANCE_LISTENER_FAILED.name]
    );
    assert!(said[1].1.starts_with("its loop failed: "), "{said:?}");
    // A loop that has ended takes no exchange: its connection is closed,
    // said, and its place given back.
    let _issuer = UnixListener::bind(&issuer).expect("the issuer's socket");
    let mut program = Program::new(&issuer);
    let Program {
        event_loop,
        listening,
        said,
        ..
    } = &mut program;
    drop(std::mem::replace(
        event_loop,
        EventLoop::new().expect("a loop"),
    ));
    let (instance, connection) = UnixStream::pair().expect("a pair");
    listening.taken(OwnedFd::from(connection), vsock_peer(3, 1_024));
    assert!(closed_unanswered(instance));
    let early: Vec<String> = said.try_iter().map(|entry| entry.text).collect();
    assert_eq!(early.len(), 1);
    assert!(
        early[0].contains("the instance 3's exchange ended early: the loop could not wait on it"),
        "{early:?}"
    );
    let (_again, connection) = UnixStream::pair().expect("a pair");
    listening.taken(OwnedFd::from(connection), vsock_peer(3, 1_024));
    assert!(
        said.try_iter().all(|entry| entry
            .message
            .is_none_or(|said| said.id != INSTANCE_CONNECTION_LIMITED.id)),
        "its place given back"
    );
    assert!(format!("{listening:?}").starts_with("Listening"));
}

/// Verifies: REQ-IDENTITY-310. Technique: scenario. Oracle: observation.
/// The kernel's own attribution of a caller of this machine: context ID 1,
/// over the loopback transport, accepted by the core's listening socket.
/// That transport is the kernel module `vsock_loopback`, which the kernel
/// does not load of itself: on a machine without it the connection fails,
/// and the test says what it lacks.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn a_caller_of_the_node_itself_is_refused_unread() {
    let listener = net::socket(AddressFamily::VSOCK, SocketType::STREAM, None).expect("made");
    net::bind(
        &listener,
        &SocketAddrVsock::new(SocketAddrVsock::ANY_CID, SocketAddrVsock::ANY_PORT),
    )
    .expect("bound");
    net::listen(&listener, 4).expect("listening");
    let port = SocketAddrVsock::try_from(net::getsockname(&listener).expect("its address"))
        .expect("vsock")
        .port();
    // The program is given the issuer's socket by its path (§5d rule 31).
    let directory = atomos_testkit::shallow::directory("instance-node").expect("a directory");
    let mut program = Program::new(&directory.path().join("never-asked"));
    let caller = net::socket(AddressFamily::VSOCK, SocketType::STREAM, None).expect("made");
    if let Err(errno) = net::connect(
        &caller,
        &SocketAddrVsock::new(SocketAddrVsock::LOCAL_CID, port),
    ) {
        // Without the loopback transport the call fails `ENODEV`, or goes to
        // the transport to a hypervisor where the machine is a guest.
        let loopback = Path::new("/sys/module/vsock_loopback").exists();
        panic!(
            "not connected to context ID 1: {}{}",
            atomos_error::said(&errno),
            if loopback {
                ""
            } else {
                "; the test needs vsock's loopback transport, the kernel module \
                 vsock_loopback, which the kernel does not load of itself: modprobe \
                 vsock_loopback"
            }
        );
    }
    net::send(&caller, &enrolment().encoded()).expect("sent");
    // Taken as the core's listening socket takes it, with the address the
    // kernel wrote.
    let taken = Descriptor(listener);
    let mut waited = [PollFd::new(&taken, PollFlags::IN)];
    let ready = event::poll(
        &mut waited,
        Some(&Timespec::from(Timeout::Answer.duration())),
    );
    assert_eq!(ready, Ok(1));
    let Ok(Some(Taken { socket, peer })) = taken.accept_stream() else {
        panic!("the caller's connection");
    };
    program.listening.taken(socket, peer);
    // Closed by the listener, nothing answered; it said why before it
    // closed.
    let mut buffer = [0_u8; 8];
    let ended = net::recv(&caller, &mut buffer, net::RecvFlags::empty());
    assert!(matches!(ended, Ok((0, 0))) || ended.is_err(), "{ended:?}");
    assert_eq!(
        program.of(&INSTANCE_CONNECTION_REFUSED),
        ["a connection is refused: the peer's context ID 1 is no instance's"]
    );
}

/// Verifies: REQ-IDENTITY-310. Technique: partition. Oracle: specification.
#[test]
fn the_program_says_its_version_refuses_an_argument_and_ends_without_its_socket() {
    let program = env!("CARGO_BIN_EXE_atomos-instance-listener");
    let out = Run::new(program)
        .args(["--version"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!(
            "{}\n",
            atomos_version::Identity::of("atomos-instance-listener")
        )
    );
    let out = Run::new(program)
        .args(["--port"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let out = Run::new(program)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(1), "{out:?}");
}
