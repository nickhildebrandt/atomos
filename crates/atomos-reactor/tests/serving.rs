// SPDX-License-Identifier: Apache-2.0

//! A reactor serving real sockets on the loopback of the test's own
//! network namespace and on Unix sockets: lines echoed over TCP, over TLS
//! and over a Unix socket, on every thread and with more than one
//! connection at once, the listener bound by the reactor or given to it;
//! a connection's deadline, its input's bound, its budget of a turn, its
//! source's bound, and a failed step's cause.

use std::cell::RefCell;
use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use atomos_cryptography::tls::nonblocking::{Acceptor, Session, Step};
use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_cryptography::tls::{Client, Uninterrupted};
use atomos_reactor::Cause;
use atomos_reactor::counts::Snapshot;
use atomos_reactor::{
    Config, Ending, Error, Handler, Io, Listening, Peer, Phase, Reactor, Service, Verdict,
};
use atomos_testkit::timeout::Timeout;

/// Each line sent back as it came, and a last one without its newline
/// once the peer ended, with one; `quit` closes the connection. The
/// endings of its connections are counted by kind; where there is one to
/// tell, each connection taken in is told on `admitted` -- before the
/// reactor reads it for the first time, in the same turn of its thread --
/// each time a connection is served on `heard`, each ending on `ends`, and
/// each connection dropped -- its source's count given back before it --
/// on `gone`.
#[derive(Debug, Default)]
struct Lines {
    endings: Arc<Endings>,
    admitted: Option<mpsc::Sender<()>>,
    heard: Option<mpsc::Sender<()>>,
    ends: Option<mpsc::Sender<Ending>>,
    gone: Option<mpsc::Sender<()>>,
}

/// The endings of a service's connections.
#[derive(Debug, Default)]
struct Endings {
    deadline: AtomicUsize,
    overflow: AtomicUsize,
    closed: AtomicUsize,
}

/// One connection of [`Lines`].
struct Line {
    endings: Arc<Endings>,
    heard: Option<mpsc::Sender<()>>,
    ends: Option<mpsc::Sender<Ending>>,
    gone: Option<mpsc::Sender<()>>,
}

impl Drop for Line {
    fn drop(&mut self) {
        if let Some(gone) = &self.gone {
            let _ = gone.send(());
        }
    }
}

impl Service for Lines {
    type Handler = Line;

    fn connected(&self, _thread: usize, _peer: &Peer) -> Line {
        if let Some(admitted) = &self.admitted {
            let _ = admitted.send(());
        }
        Line {
            endings: Arc::clone(&self.endings),
            heard: self.heard.clone(),
            ends: self.ends.clone(),
            gone: self.gone.clone(),
        }
    }
}

impl Handler for Line {
    fn serve(&mut self, io: &mut Io<'_>) -> Verdict {
        if let Some(heard) = &self.heard {
            let _ = heard.send(());
        }
        while let Some(end) = io.input().iter().position(|&byte| byte == b'\n') {
            let prefix = io.protocol().map_or(0, <[u8]>::len);
            if io.room() < prefix + end + 1 {
                // Served once what is queued is sent.
                break;
            }
            let line = io.input()[..=end].to_vec();
            io.consume(line.len());
            io.served();
            if line == b"quit\n" {
                return Verdict::Close;
            }
            let mut answer = io.protocol().map_or_default(<[u8]>::to_vec);
            answer.extend_from_slice(&line);
            if io.send(&answer).is_err() {
                return Verdict::Close;
            }
            io.phase(Phase::Idle);
        }
        let rest = io.input().len();
        if io.ended() && rest > 0 && io.room() > rest {
            let last = [io.input(), b"\n"].concat();
            io.consume(rest);
            io.served();
            // Closed either way: answered, or with no room for the answer.
            let _ = io.send(&last);
            return Verdict::Close;
        }
        if rest > 0 {
            io.phase(Phase::Body);
        }
        Verdict::Keep
    }

    fn ended(&mut self, ending: Ending) {
        if let Some(ends) = &self.ends {
            let _ = ends.send(ending);
        }
        let count = match ending {
            Ending::Deadline => &self.endings.deadline,
            Ending::Overflow => &self.endings.overflow,
            Ending::Closed => &self.endings.closed,
            Ending::Peer | Ending::Failed | Ending::Stopped => return,
        };
        count.fetch_add(1, Ordering::SeqCst);
    }
}

/// A configuration on the loopback's port 0, its threads on `threads` of
/// the test's own processors -- the first, again where it has fewer.
fn config(threads: usize) -> Config {
    let thread = atomos_syscall::thread::gettid().expect("the thread's ID");
    let mine = atomos_syscall::process::sched_getaffinity(thread).expect("the processors");
    let mut config = Config::new(Listening::Bound(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))));
    config.processors = Some((0..threads).map(|at| mine[at % mine.len()]).collect());
    config
}

/// The TCP address `reactor` listens on.
fn address(reactor: &Reactor) -> SocketAddr {
    reactor.address().expect("a TCP address")
}

/// A connection to `reactor`, read and written within
/// [`Timeout::Answer`].
fn connected(reactor: &Reactor) -> Uninterrupted<TcpStream> {
    let stream = TcpStream::connect(address(reactor)).expect("connected");
    Uninterrupted::new(stream, Timeout::Answer.duration())
}

/// What `stream` says until it closes, or is reset: a server that closes
/// a connection with bytes of it unread resets it.
fn to_the_end(mut stream: Uninterrupted<TcpStream>) -> Vec<u8> {
    let mut said = Vec::new();
    let mut room = [0; 4_096];
    loop {
        match stream.read(&mut room) {
            Ok(0) => return said,
            Ok(count) => said.extend_from_slice(&room[..count]),
            Err(error) => {
                assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
                return said;
            }
        }
    }
}

/// The counts of every thread added up.
fn total(reactor: &Reactor) -> Snapshot {
    reactor
        .counts()
        .iter()
        .fold(Snapshot::default(), |sum, counts| Snapshot {
            held: sum.held + counts.held,
            accepted: sum.accepted + counts.accepted,
            refused_source: sum.refused_source + counts.refused_source,
            refused_full: sum.refused_full + counts.refused_full,
            requests: sum.requests + counts.requests,
            turns: sum.turns + counts.turns,
            unwaited: sum.unwaited + counts.unwaited,
            events: sum.events + counts.events,
            most_events: sum.most_events.max(counts.most_events),
            expired: sum.expired + counts.expired,
            spent: sum.spent + counts.spent,
            refused_buffer: sum.refused_buffer + counts.refused_buffer,
            refused_accept: sum.refused_accept + counts.refused_accept,
            listener_shut: sum.listener_shut + counts.listener_shut,
            severed: std::array::from_fn(|at| sum.severed[at] + counts.severed[at]),
        })
}

#[test]
fn lines_are_echoed_on_every_connection_of_every_thread_and_quit_closes_one() {
    let service = Lines::default();
    let endings = Arc::clone(&service.endings);
    let reactor = Reactor::start(config(4), service).expect("started");
    assert_eq!(reactor.threads(), 4);
    let mut streams: Vec<_> = (0..32).map(|_| connected(&reactor)).collect();
    for (at, stream) in streams.iter_mut().enumerate() {
        // Two lines in one write, and one cut across two.
        stream
            .write_all(format!("one {at}\ntwo {at}\nthr").as_bytes())
            .expect("written");
    }
    for (at, stream) in streams.iter_mut().enumerate() {
        stream
            .write_all(format!("ee {at}\nquit\n").as_bytes())
            .expect("written");
    }
    for (at, stream) in streams.into_iter().enumerate() {
        assert_eq!(
            String::from_utf8(to_the_end(stream)).expect("text"),
            format!("one {at}\ntwo {at}\nthree {at}\n")
        );
    }
    let counts = total(&reactor);
    assert_eq!((counts.accepted, counts.requests), (32, 128));
    // Each thread is a listener of the group: the connections are shared
    // out among them, though not evenly.
    assert!(
        reactor
            .counts()
            .iter()
            .filter(|counts| counts.accepted > 0)
            .count()
            > 1
    );
    reactor.stop().expect("stopped");
    // Each handler is told its close once the connection's sending is
    // shut, which its peer may read before: counted once the threads end.
    assert_eq!(endings.closed.load(Ordering::SeqCst), 32);
}

#[test]
fn a_connection_that_sends_no_head_is_closed_at_its_deadline() {
    let service = Lines::default();
    let endings = Arc::clone(&service.endings);
    let mut config = config(1);
    config.bounds.head = Duration::from_millis(200);
    let reactor = Reactor::start(config, service).expect("started");
    let stream = connected(&reactor);
    assert_eq!(to_the_end(stream), b"");
    assert_eq!(endings.deadline.load(Ordering::SeqCst), 1);
    assert_eq!(total(&reactor).expired, 1);
    reactor.stop().expect("stopped");
}

#[test]
fn a_line_longer_than_a_block_ends_its_connection_and_no_other() {
    let service = Lines::default();
    let endings = Arc::clone(&service.endings);
    let mut config = config(1);
    config.bounds.block = 64;
    let reactor = Reactor::start(config, service).expect("started");
    let mut long = connected(&reactor);
    let mut short = connected(&reactor);
    long.write_all(&[b'x'; 100]).expect("written");
    assert_eq!(to_the_end(long), b"");
    assert_eq!(endings.overflow.load(Ordering::SeqCst), 1);
    short.write_all(b"fits\nquit\n").expect("written");
    assert_eq!(to_the_end(short), b"fits\n");
    reactor.stop().expect("stopped");
}

#[test]
fn a_connection_that_sends_more_than_a_turn_s_budget_is_served_over_several_turns() {
    let mut config = config(1);
    config.bounds.turn = 1_024;
    let reactor = Reactor::start(config, Lines::default()).expect("started");
    let mut stream = connected(&reactor);
    let line = [&[b'y'; 99][..], b"\n"].concat();
    let sent: Vec<u8> = line.repeat(2_000);
    let writer = {
        let mut stream = Uninterrupted::new(
            stream.get_ref().try_clone().expect("a second handle"),
            Timeout::Answer.duration(),
        );
        let sent = sent.clone();
        std::thread::spawn(move || {
            stream.write_all(&sent).expect("written");
            stream.write_all(b"quit\n").expect("written");
        })
    };
    let mut echoed = Vec::new();
    stream.read_to_end(&mut echoed).expect("read to the end");
    writer.join().expect("the writer");
    assert_eq!(echoed, sent);
    assert!(total(&reactor).spent > 0);
    reactor.stop().expect("stopped");
}

#[test]
fn pipelined_lines_past_the_output_s_bound_are_served_as_the_answers_are_sent() {
    let mut config = config(1);
    config.bounds.output = 64;
    let reactor = Reactor::start(config, Lines::default()).expect("started");
    let mut stream = connected(&reactor);
    let lines = (0..50)
        .map(|at| format!("line {at:02}\n"))
        .collect::<Vec<_>>()
        .concat();
    // One write: every line is in the connection's input before the first
    // is answered, and the answers fill the bound many times over.
    stream
        .write_all(format!("{lines}quit\n").as_bytes())
        .expect("written");
    assert_eq!(String::from_utf8(to_the_end(stream)).expect("text"), lines);
    // A peer that ends its sending after its lines is answered every one
    // of them before the connection closes.
    let mut stream = connected(&reactor);
    stream.write_all(lines.as_bytes()).expect("written");
    stream.write_all(b"last").expect("written");
    stream
        .get_ref()
        .shutdown(std::net::Shutdown::Write)
        .expect("its sending ended");
    assert_eq!(
        String::from_utf8(to_the_end(stream)).expect("text"),
        format!("{lines}last\n")
    );
    reactor.stop().expect("stopped");
}

#[test]
fn a_source_holds_at_most_its_bound_of_connections() {
    let (dropped, gone) = mpsc::channel();
    let service = Lines {
        gone: Some(dropped),
        ..Lines::default()
    };
    let mut config = config(2);
    config.bounds.per_source = std::num::NonZeroU32::MIN.saturating_add(1);
    let reactor = Reactor::start(config, service).expect("started");
    let mut held: Vec<_> = (0..2).map(|_| connected(&reactor)).collect();
    for stream in &mut held {
        stream.write_all(b"in\n").expect("written");
        let mut answer = [0; 3];
        stream.read_exact(&mut answer).expect("answered");
    }
    // The third is accepted by the kernel and closed by the reactor
    // before a byte of it is read.
    let third = connected(&reactor);
    assert_eq!(to_the_end(third), b"");
    assert_eq!(total(&reactor).refused_source, 1);
    // The refused third was never a connection of the service's.
    assert!(gone.try_recv().is_err());
    // One ends, and once the reactor has dropped it another is let in.
    drop(held.pop());
    gone.recv_timeout(Timeout::Answer.duration())
        .expect("the second dropped");
    let mut fourth = connected(&reactor);
    fourth.write_all(b"again\nquit\n").expect("written");
    assert_eq!(to_the_end(fourth), b"again\n");
    assert_eq!(total(&reactor).refused_source, 1);
    reactor.stop().expect("stopped");
}

#[test]
fn a_reactor_is_refused_a_congestion_control_the_kernel_does_not_allow() {
    let mut config = config(1);
    config.congestion = Some("reno".to_owned());
    let reactor = Reactor::start(config, Lines::default()).expect("reno is always allowed");
    let mut stream = connected(&reactor);
    stream.write_all(b"reno\nquit\n").expect("written");
    assert_eq!(to_the_end(stream), b"reno\n");
    reactor.stop().expect("stopped");
    let mut config = self::config(1);
    config.congestion = Some("no-such-control".to_owned());
    let refused = Reactor::start(config, Lines::default());
    assert!(matches!(
        refused,
        Err(Error::Kernel {
            call: "setsockopt",
            ..
        })
    ));
    let mut config = self::config(1);
    config.processors = Some(Vec::new());
    assert!(matches!(
        Reactor::start(config, Lines::default()),
        Err(Error::NoProcessor)
    ));
}

#[test]
fn lines_are_echoed_over_tls_by_the_policy_s_handshake() {
    let acceptor =
        Acceptor::self_certified("reactor.test", &[b"h2", b"http/1.1"]).expect("an acceptor");
    let root = acceptor.certificate().to_owned();
    let mut config = config(2);
    config.tls = Some(acceptor);
    let reactor = Reactor::start(config, Lines::default()).expect("started");
    let client = Client::trusting_only(
        root.as_bytes(),
        atomos_cryptography::tls::revocation::Authority::Project,
        Checked::Not(Unchecked::TestAuthority),
    )
    .expect("a client");
    let mut sessions: Vec<_> = (0..8)
        .map(|_| {
            client
                .session("reactor.test", connected(&reactor), &[b"http/1.1"])
                .expect("a session")
        })
        .collect();
    for (at, session) in sessions.iter_mut().enumerate() {
        // The socket waits: every step is done at once.
        assert_eq!(session.handshake().expect("shaken"), Step::Done(()));
        // The server's first of those the client offered.
        assert_eq!(session.protocol(), Some(&b"http/1.1"[..]));
        assert_eq!(session.version(), "TLSv1.3");
        assert!(session.group().is_some_and(|group| group.contains("MLKEM")));
        let line = format!("over tls {at}\nquit\n");
        assert_eq!(
            session.write(line.as_bytes()).expect("written"),
            Step::Done(line.len())
        );
    }
    for (at, session) in sessions.iter_mut().enumerate() {
        let mut answer = Vec::new();
        let mut space = [0; 64];
        loop {
            match session.read(&mut space).expect("read") {
                Step::Done(0) => break,
                Step::Done(count) => answer.extend_from_slice(&space[..count]),
                Step::Wants(want) => panic!("a socket that waits wants nothing: {want:?}"),
            }
        }
        // The protocol the reactor agreed is the answer's prefix.
        assert_eq!(answer, format!("http/1.1over tls {at}\n").into_bytes());
    }
    assert_eq!(total(&reactor).requests, 16);
    reactor.stop().expect("stopped");
}

#[test]
#[ignore = "an oracle: needs openssl, and the mechanism stage runs it"]
fn openssl_s_client_agrees_the_protocol_and_the_policy_s_tls_with_the_reactor() {
    let acceptor =
        Acceptor::self_certified("reactor.test", &[b"h2", b"http/1.1"]).expect("an acceptor");
    let directory = tempfile::Builder::new()
        .prefix("atomos-reactor-oracle-")
        .tempdir()
        .expect("a directory of the test's own");
    let root = directory.path().join("root.pem");
    std::fs::write(&root, acceptor.certificate()).expect("the root written");
    let mut config = config(2);
    config.tls = Some(acceptor);
    let reactor = Reactor::start(config, Lines::default()).expect("started");
    let mut child = atomos_testkit::run::command("openssl")
        .args(["s_client", "-brief", "-ign_eof", "-alpn", "http/1.1"])
        .args(["-servername", "reactor.test"])
        .args([
            "-verify_hostname",
            "reactor.test",
            "-verify_return_error",
            "-CAfile",
        ])
        .arg(&root)
        .arg("-connect")
        .arg(address(&reactor).to_string())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("openssl runs");
    child
        .stdin
        .take()
        .expect("its input")
        .write_all(b"oracle\nquit\n")
        .expect("written");
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || done.send(child.wait_with_output()));
    let output = finished
        .recv_timeout(Timeout::Start.duration())
        .expect("s_client ends as the reactor closes")
        .expect("its output");
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{said}");
    // The protocol the reactor agreed is the answer's prefix.
    assert_eq!(output.stdout, b"http/1.1oracle\n");
    assert!(said.contains("Protocol version: TLSv1.3"), "{said}");
    assert!(said.contains("Verification: OK"), "{said}");
    reactor.stop().expect("stopped");
}

/// Each connection told who it is -- its peer's address and its thread,
/// in one answer shared rather than copied -- and closed.
struct Who;

impl Service for Who {
    type Handler = Who;

    fn connected(&self, _thread: usize, _peer: &Peer) -> Who {
        Who
    }
}

impl Handler for Who {
    fn serve(&mut self, io: &mut Io<'_>) -> Verdict {
        let asked = io.input().len();
        io.consume(asked);
        let answer = format!("{} {}\n", io.peer(), io.thread());
        let _ = io.send_shared(&Arc::from(answer.into_bytes()));
        Verdict::Close
    }
}

#[test]
fn a_reactor_given_no_processors_runs_a_thread_on_each_its_starter_may_run_on() {
    let thread = atomos_syscall::thread::gettid().expect("the thread's ID");
    let mine = atomos_syscall::process::sched_getaffinity(thread).expect("the processors");
    let config = Config::new(Listening::Bound(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))));
    let reactor = Reactor::start(config, Who).expect("started");
    assert_eq!(reactor.threads(), mine.len());
    let mut stream = connected(&reactor);
    let ours = stream.get_ref().local_addr().expect("its address");
    stream.write_all(b"who?").expect("written");
    let answer = String::from_utf8(to_the_end(stream)).expect("text");
    let (peer, thread) = answer
        .trim_end()
        .split_once(' ')
        .expect("an address and a thread");
    assert_eq!(peer, ours.to_string());
    assert!(
        thread
            .parse::<usize>()
            .is_ok_and(|thread| thread < mine.len())
    );
    reactor.stop().expect("stopped");
}

#[test]
fn a_reactor_on_a_processor_the_system_does_not_have_is_refused_it() {
    let mut config = config(1);
    config.processors = Some(vec![1_000]);
    let refused = Reactor::start(config, Lines::default());
    assert!(
        matches!(
            refused,
            Err(Error::Kernel {
                call: "sched_setaffinity",
                ..
            })
        ),
        "{refused:?}"
    );
}

#[test]
fn a_thread_holds_at_most_its_bound_of_connections() {
    let mut config = config(1);
    config.bounds.connections = 1;
    let reactor = Reactor::start(config, Lines::default()).expect("started");
    let mut first = connected(&reactor);
    first.write_all(b"in\n").expect("written");
    let mut answer = [0; 3];
    first.read_exact(&mut answer).expect("answered");
    // The second is accepted by the kernel and closed by the reactor
    // before a byte of it is read.
    let second = connected(&reactor);
    assert_eq!(to_the_end(second), b"");
    assert_eq!(total(&reactor).refused_full, 1);
    reactor.stop().expect("stopped");
}

#[test]
fn a_peer_that_speaks_no_tls_to_a_tls_reactor_is_closed() {
    let mut config = config(1);
    config.tls = Some(Acceptor::self_certified("reactor.test", &[]).expect("an acceptor"));
    let reactor = Reactor::start(config, Lines::default()).expect("started");
    let mut stream = connected(&reactor);
    stream
        .write_all(b"GET / HTTP/1.1\r\n\r\n")
        .expect("written");
    // An alert, at most, and the end.
    let said = to_the_end(stream);
    assert!(said.len() < 64, "{said:?}");
    assert_eq!(total(&reactor).requests, 0);
    reactor.stop().expect("stopped");
}

#[test]
fn connections_that_find_the_pool_lent_out_are_served_once_blocks_are_given_back() {
    let (admitted, admitting) = mpsc::channel();
    let (heard, hearing) = mpsc::channel();
    let service = Lines {
        admitted: Some(admitted),
        heard: Some(heard),
        ..Lines::default()
    };
    // Two blocks: a connection with half a line holds one, and its answer
    // takes another.
    let mut config = config(1);
    config.bounds.blocks = 2;
    let reactor = Reactor::start(config, service).expect("started");
    let wait = Timeout::Answer.duration();
    let mut first = connected(&reactor);
    first.write_all(b"x\nyy").expect("written");
    hearing.recv_timeout(wait).expect("the first served");
    // The second reads into the last block, and has none to answer in.
    let mut second = connected(&reactor);
    second.write_all(b"x\nyy").expect("written");
    hearing.recv_timeout(wait).expect("the second served");
    // The third finds none to read into: the reactor reads a connection
    // it takes in at once, in the turn that takes it -- the block before
    // the socket -- so once it was taken in, it was refused, and nothing
    // the first does afterwards comes before. Given back before the third
    // was taken in, the first's block was the third's, and nothing was
    // refused (train U's coverage run, 2026-12-27).
    let mut third = connected(&reactor);
    third.write_all(b"c\n").expect("written");
    for which in ["the first", "the second", "the third"] {
        assert_eq!(admitting.recv_timeout(wait), Ok(()), "{which} taken in");
    }
    // The first goes, its answer unread -- reset, its block given back:
    // the second is answered in it.
    drop(first);
    let mut echoed = [0; 2];
    second.read_exact(&mut echoed).expect("answered");
    assert_eq!(&echoed, b"x\n");
    assert!(total(&reactor).refused_buffer > 0);
    reactor.stop().expect("stopped");
}

/// Every connection answered a body of [`BIG`] bytes, many times what a
/// socket holds, shared rather than copied, and closed.
struct Big;

/// The length of [`Big`]'s body.
const BIG: usize = 32 << 20;

impl Service for Big {
    type Handler = Big;

    fn connected(&self, _thread: usize, _peer: &Peer) -> Big {
        Big
    }
}

impl Handler for Big {
    fn serve(&mut self, io: &mut Io<'_>) -> Verdict {
        let asked = io.input().len();
        io.consume(asked);
        let _ = io.send_shared(&Arc::from(vec![b'z'; BIG]));
        Verdict::Close
    }
}

#[test]
fn an_answer_the_socket_has_no_room_for_is_sent_as_it_makes_room() {
    let mut config = config(1);
    config.bounds.output = 2 * BIG;
    let reactor = Reactor::start(config, Big).expect("started");
    let mut stream = connected(&reactor);
    stream.write_all(b"?").expect("written");
    let answer = to_the_end(stream);
    assert_eq!(answer.len(), BIG);
    assert!(answer.iter().all(|&byte| byte == b'z'));
    reactor.stop().expect("stopped");
}

#[test]
fn a_handler_without_room_for_its_next_answer_slows_its_connection_rather_than_ending_it() {
    let service = Lines::default();
    let endings = Arc::clone(&service.endings);
    let mut config = config(1);
    // Two answers fill the output's bound but for less than a third, and
    // a block holds a line and a half.
    config.bounds.block = 64;
    config.bounds.output = 100;
    let reactor = Reactor::start(config, service).expect("started");
    let lines = (0..10)
        .map(|at| format!("{at:039}\n"))
        .collect::<Vec<_>>()
        .concat();
    let mut stream = connected(&reactor);
    stream
        .write_all(format!("{lines}quit\n").as_bytes())
        .expect("written");
    assert_eq!(String::from_utf8(to_the_end(stream)).expect("text"), lines);
    assert_eq!(endings.overflow.load(Ordering::SeqCst), 0);
    reactor.stop().expect("stopped");
}

/// Each line answered with itself and then a body held once, both queued
/// only where the connection's room holds them -- else left until its
/// answers are sent --, and the connection idle once answered. Its
/// connections' endings told on `ends`.
struct Answers {
    body: Arc<[u8]>,
    ends: mpsc::Sender<Ending>,
}

/// One connection of [`Answers`].
struct Answered {
    body: Arc<[u8]>,
    ends: mpsc::Sender<Ending>,
}

impl Service for Answers {
    type Handler = Answered;

    fn connected(&self, _thread: usize, _peer: &Peer) -> Answered {
        Answered {
            body: Arc::clone(&self.body),
            ends: self.ends.clone(),
        }
    }
}

impl Handler for Answered {
    fn serve(&mut self, io: &mut Io<'_>) -> Verdict {
        while let Some(end) = io.input().iter().position(|&byte| byte == b'\n') {
            if io.room() < end + 1 + self.body.len() {
                // Served once what is queued is sent.
                break;
            }
            let line = io.input()[..=end].to_vec();
            io.consume(line.len());
            io.served();
            if io.send(&line).is_err() || io.send_shared(&self.body).is_err() {
                return Verdict::Close;
            }
            io.phase(Phase::Idle);
        }
        Verdict::Keep
    }

    fn ended(&mut self, ending: Ending) {
        let _ = self.ends.send(ending);
    }
}

/// The bytes a narrow peer's receive buffer is asked to hold: the kernel
/// keeps twice it.
const NARROW: usize = 4 << 10;

/// The unsent bytes the kernel holds for a connection in the tests of
/// sending: the rest of an answer waits in the reactor.
const UNSENT: std::num::NonZeroU32 = std::num::NonZeroU32::MIN.saturating_add((4 << 10) - 1);

/// A reactor of one thread serving [`Answers`] of `body` bytes under
/// `bounds`'s changes to the default -- the kernel holding [`UNSENT`] of
/// an answer and the phases' bounds long --, and where its connections'
/// endings are told.
fn answering(
    body: usize,
    bounds: impl FnOnce(&mut atomos_reactor::Bounds),
) -> (Reactor, mpsc::Receiver<Ending>) {
    let (ends, told) = mpsc::channel();
    let mut config = config(1);
    config.bounds.unsent = UNSENT;
    config.bounds.head = Duration::from_secs(600);
    config.bounds.body = Duration::from_secs(600);
    config.bounds.idle = Duration::from_secs(600);
    bounds(&mut config.bounds);
    let service = Answers {
        body: Arc::from(vec![b'z'; body]),
        ends,
    };
    (Reactor::start(config, service).expect("started"), told)
}

/// A connection to `reactor` whose receive buffer holds [`NARROW`] bytes,
/// so that what it does not read waits in the server: read and written
/// within [`Timeout::Answer`].
fn narrow(reactor: &Reactor) -> Uninterrupted<TcpStream> {
    use atomos_syscall::net::{AddressFamily, SocketType};
    let socket = atomos_syscall::net::socket(AddressFamily::INET, SocketType::STREAM, None)
        .expect("a socket");
    atomos_syscall::net::sockopt::set_socket_recv_buffer_size(&socket, NARROW)
        .expect("its receive buffer");
    atomos_syscall::net::connect(&socket, &address(reactor)).expect("connected");
    Uninterrupted::new(TcpStream::from(socket), Timeout::Answer.duration())
}

/// Verifies: REQ-SERVING-16 (`Handler::serve`: a request left for want of
/// room is served once the answer is sent), finding speed-r18-1.
/// Technique: scenario, answers that drain over many writes. Oracle:
/// specification.
///
/// Ten requests pipelined, each answered only where the room holds its
/// answer, which one answer fits and two do not; each answer many times
/// what the kernel takes at once, so that it is sent over many writes and
/// the output emptied by a write's readiness, not by the turn that queued
/// it. All ten are answered, in order, the phases' deadlines ten minutes
/// away: a request left lying would stall until the read's own bound.
#[test]
fn requests_left_for_room_are_served_once_an_answer_drained_over_many_writes() {
    let body = 64 << 10;
    let (reactor, _ends) = answering(body, |bounds| bounds.output = body + body / 2);
    let mut stream = narrow(&reactor);
    let asked: Vec<u8> = (0..10_u8)
        .flat_map(|at| [b'0' + at / 10, b'0' + at % 10, b'\n'])
        .collect();
    stream.write_all(&asked).expect("written");
    for at in 0..10 {
        let mut line = [0; 3];
        stream.read_exact(&mut line).expect("an answer's line");
        assert_eq!(line, *format!("{at:02}\n").as_bytes());
        let mut answer = vec![0; body];
        stream.read_exact(&mut answer).expect("an answer's body");
        assert!(answer.iter().all(|&byte| byte == b'z'));
    }
    assert_eq!(total(&reactor).expired, 0);
    reactor.stop().expect("stopped");
}

#[test]
fn a_connection_waiting_for_a_block_whose_peer_resets_it_ends_at_once() {
    let (heard, hearing) = mpsc::channel();
    let (told, ends) = mpsc::channel();
    let service = Lines {
        heard: Some(heard),
        ends: Some(told),
        ..Lines::default()
    };
    let mut config = config(1);
    config.bounds.blocks = 2;
    // Only a reset ends the waiting connection before the test does.
    config.bounds.idle = Duration::from_secs(600);
    let reactor = Reactor::start(config, service).expect("started");
    let wait = Timeout::Answer.duration();
    // The third is answered while the pool has blocks, and leaves its
    // answer unread.
    let mut third = connected(&reactor);
    third.write_all(b"c\n").expect("written");
    hearing.recv_timeout(wait).expect("the third served");
    // The first holds a block with half a line; the second holds the
    // other, and has none to answer in.
    let mut first = connected(&reactor);
    first.write_all(b"a\nbb").expect("written");
    hearing.recv_timeout(wait).expect("the first served");
    let mut second = connected(&reactor);
    second.write_all(b"b\ncc").expect("written");
    hearing.recv_timeout(wait).expect("the second served");
    // The third goes, its answer unread: reset. It finds no block, waits
    // for one, and its reset ends it -- not its deadline, minutes away.
    drop(third);
    assert_eq!(ends.recv_timeout(wait), Ok(Ending::Failed));
    assert!(total(&reactor).refused_buffer > 0);
    drop((first, second));
    reactor.stop().expect("stopped");
}

#[test]
fn a_closed_connection_lingers_and_reads_what_the_peer_still_sends_so_its_answer_is_not_reset() {
    // A block of a kibibyte: what the reactor has not read when its
    // handler closes is still the kernel's, which a close would answer
    // with a reset.
    let mut config = config(1);
    config.bounds.block = 1_024;
    let reactor = Reactor::start(config, Lines::default()).expect("started");
    let mut stream = connected(&reactor);
    // A request, a close, and more the peer sends before it reads the
    // answer -- an HTTP client's pipeline behind `Connection: close` --
    // in one write, so that the rest is there as the handler closes.
    let writer = {
        let mut stream = stream.get_ref().try_clone().expect("a second handle");
        std::thread::spawn(move || {
            let sent = [&b"a\nquit\n"[..], &vec![b'j'; 256 << 10]].concat();
            // The reactor may end before all of it is read: whatever goes.
            let _ = stream.write_all(&sent);
        })
    };
    let mut answer = Vec::new();
    stream
        .read_to_end(&mut answer)
        .expect("the answer, and the end, not a reset");
    assert_eq!(answer, b"a\n");
    writer.join().expect("the writer");
    reactor.stop().expect("stopped");
}

#[test]
fn a_lingering_connection_is_closed_at_its_bound_of_time_or_of_bytes() {
    // Of time: the peer reads the end and sends nothing more, nor closes.
    let (dropped, gone) = mpsc::channel();
    let service = Lines {
        gone: Some(dropped),
        ..Lines::default()
    };
    let mut config = config(1);
    config.bounds.linger = Duration::from_millis(200);
    let reactor = Reactor::start(config, service).expect("started");
    let mut stream = connected(&reactor);
    stream.write_all(b"quit\n").expect("written");
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).expect("the end");
    gone.recv_timeout(Timeout::Answer.duration())
        .expect("closed at the linger's end");
    assert_eq!(total(&reactor).expired, 0);
    reactor.stop().expect("stopped");
    // Of bytes: the peer sends on, the linger's time far off.
    let (dropped, gone) = mpsc::channel();
    let service = Lines {
        gone: Some(dropped),
        ..Lines::default()
    };
    let mut config = self::config(1);
    config.bounds.linger = Duration::from_secs(600);
    config.bounds.linger_bytes = 1_024;
    let reactor = Reactor::start(config, service).expect("started");
    let mut stream = connected(&reactor);
    stream.write_all(b"quit\n").expect("written");
    // The reactor may close before all of it is read: whatever goes.
    let _ = stream.write_all(&vec![b'j'; 64 << 10]);
    gone.recv_timeout(Timeout::Answer.duration())
        .expect("closed past the linger's bytes");
    drop(stream);
    reactor.stop().expect("stopped");
}

#[test]
fn a_tls_read_that_stopped_short_at_the_output_s_bound_is_read_on_from_the_session() {
    let acceptor = Acceptor::self_certified("reactor.test", &[]).expect("an acceptor");
    let root = acceptor.certificate().to_owned();
    let mut config = config(1);
    // A block holds half of the record the lines come in, and its answers
    // fill the output's bound.
    config.bounds.block = 1_024;
    config.bounds.output = 1_024;
    config.tls = Some(acceptor);
    let reactor = Reactor::start(config, Lines::default()).expect("started");
    let client = Client::trusting_only(
        root.as_bytes(),
        atomos_cryptography::tls::revocation::Authority::Project,
        Checked::Not(Unchecked::TestAuthority),
    )
    .expect("a client");
    let mut session = client
        .session("reactor.test", connected(&reactor), &[])
        .expect("a session");
    assert_eq!(session.handshake().expect("shaken"), Step::Done(()));
    let lines = (0..64)
        .map(|at| format!("{at:031}\n"))
        .collect::<Vec<_>>()
        .concat();
    // One write, one record.
    let sent = format!("{lines}quit\n");
    assert_eq!(
        session.write(sent.as_bytes()).expect("written"),
        Step::Done(sent.len())
    );
    let mut answer = Vec::new();
    let mut space = [0; 4_096];
    loop {
        match session.read(&mut space).expect("read") {
            Step::Done(0) => break,
            Step::Done(count) => answer.extend_from_slice(&space[..count]),
            Step::Wants(want) => panic!("a socket that waits wants nothing: {want:?}"),
        }
    }
    assert_eq!(String::from_utf8(answer).expect("text"), lines);
    reactor.stop().expect("stopped");
}

#[test]
fn each_phase_s_deadline_and_the_lifetime_close_a_connection_that_keeps_to_none() {
    // The body's: half a line, and nothing more.
    let service = Lines::default();
    let endings = Arc::clone(&service.endings);
    let mut config = config(1);
    config.bounds.body = Duration::from_millis(200);
    let reactor = Reactor::start(config, service).expect("started");
    let mut stream = connected(&reactor);
    stream.write_all(b"half").expect("written");
    assert_eq!(to_the_end(stream), b"");
    assert_eq!(endings.deadline.load(Ordering::SeqCst), 1);
    reactor.stop().expect("stopped");
    // The idle one's: a line answered, and nothing more.
    let service = Lines::default();
    let endings = Arc::clone(&service.endings);
    let mut config = self::config(1);
    config.bounds.idle = Duration::from_millis(200);
    let reactor = Reactor::start(config, service).expect("started");
    let mut stream = connected(&reactor);
    stream.write_all(b"one\n").expect("written");
    assert_eq!(to_the_end(stream), b"one\n");
    assert_eq!(endings.deadline.load(Ordering::SeqCst), 1);
    reactor.stop().expect("stopped");
    // The lifetime's, before the idle one's: a connection is kept so long
    // in all.
    let service = Lines::default();
    let endings = Arc::clone(&service.endings);
    let mut config = self::config(1);
    config.bounds.idle = Duration::from_secs(600);
    config.bounds.lifetime = Duration::from_millis(300);
    let reactor = Reactor::start(config, service).expect("started");
    let mut stream = connected(&reactor);
    stream.write_all(b"two\n").expect("written");
    assert_eq!(to_the_end(stream), b"two\n");
    assert_eq!(endings.deadline.load(Ordering::SeqCst), 1);
    reactor.stop().expect("stopped");
}

/// A peer's socket whose writes are held rather than sent while `held`
/// holds a list: what its TLS session writes taken as the bytes of whole
/// records, for the test to send as it likes.
struct Holding {
    stream: Uninterrupted<TcpStream>,
    held: Rc<RefCell<Option<Vec<u8>>>>,
}

impl std::io::Read for Holding {
    fn read(&mut self, room: &mut [u8]) -> std::io::Result<usize> {
        self.stream.read(room)
    }
}

impl std::io::Write for Holding {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if let Some(held) = self.held.borrow_mut().as_mut() {
            held.extend_from_slice(bytes);
            return Ok(bytes.len());
        }
        self.stream.write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

/// A peer of a TLS reactor: its session, shaken, which agreed no
/// protocol, so that [`Lines`] answers each line as it came; and its
/// socket, to send what the session's writes held.
struct TlsPeer {
    session: Session<Holding>,
    held: Rc<RefCell<Option<Vec<u8>>>>,
    socket: TcpStream,
}

impl TlsPeer {
    /// A peer of `reactor`, trusting what `client` trusts, its handshake
    /// done.
    fn shaken(reactor: &Reactor, client: &Client) -> Self {
        let stream = connected(reactor);
        let socket = stream.get_ref().try_clone().expect("a second handle");
        let held = Rc::new(RefCell::new(None));
        let holding = Holding {
            stream,
            held: Rc::clone(&held),
        };
        let mut session = client
            .session("reactor.test", holding, &[])
            .expect("a session");
        assert_eq!(session.handshake().expect("shaken"), Step::Done(()));
        Self {
            session,
            held,
            socket,
        }
    }

    /// The records of `lines`, a record each, as the session writes them:
    /// held, not sent.
    fn records(&mut self, lines: &[&[u8]]) -> Vec<u8> {
        *self.held.borrow_mut() = Some(Vec::new());
        for line in lines {
            assert_eq!(
                self.session.write(line).expect("written"),
                Step::Done(line.len())
            );
        }
        self.held.borrow_mut().take().expect("what was held")
    }

    /// `bytes` sent as they are.
    fn send(&mut self, bytes: &[u8]) {
        self.socket.write_all(bytes).expect("sent");
    }

    /// The next `length` bytes the reactor answered, within
    /// [`Timeout::Answer`] each read.
    fn answer(&mut self, length: usize) -> Vec<u8> {
        let mut answer = Vec::new();
        let mut room = [0; 256];
        while answer.len() < length {
            match self.session.read(&mut room).expect("read") {
                Step::Done(0) => break,
                Step::Done(count) => answer.extend_from_slice(&room[..count]),
                Step::Wants(want) => panic!("a socket that waits wants nothing: {want:?}"),
            }
        }
        answer
    }

    /// `line` sent in its own record, and its echo read.
    fn echoed(&mut self, line: &[u8]) {
        let record = self.records(&[line]);
        self.send(&record);
        assert_eq!(self.answer(line.len()), line);
    }
}

/// A TLS reactor of one thread, serving [`Lines`] -- a turn's budget
/// `turn` where one is given -- and a client that trusts it.
fn tls_reactor(turn: Option<usize>) -> (Reactor, Client) {
    let acceptor = Acceptor::self_certified("reactor.test", &[]).expect("an acceptor");
    let root = acceptor.certificate().to_owned();
    let mut config = config(1);
    config.tls = Some(acceptor);
    if let Some(turn) = turn {
        config.bounds.turn = turn;
    }
    let reactor = Reactor::start(config, Lines::default()).expect("started");
    let client = Client::trusting_only(
        root.as_bytes(),
        atomos_cryptography::tls::revocation::Authority::Project,
        Checked::Not(Unchecked::TestAuthority),
    )
    .expect("a client");
    (reactor, client)
}

/// The round trips a peer that rests is weighed by: its thread's turns
/// counted over them.
const ROUND_TRIPS: u64 = 20;

/// `count` peers of a reactor of one thread each send the first half of a
/// record and rest; a peer of its own then sends [`ROUND_TRIPS`] lines a
/// record each, every one answered before the next. Each line costs the
/// thread a turn that waited for it, and the resting peers no turn that
/// did not wait: a thread that served one of them again at each turn, for
/// bytes its session holds a part of a record of, would turn without
/// waiting for as long as it rests. Then each sends the rest of its
/// record, and is answered its line.
fn resting_on_parts_of_records(count: usize) {
    let (reactor, client) = tls_reactor(None);
    let mut resting: Vec<(TlsPeer, Vec<u8>)> = (0..count)
        .map(|_| {
            let mut peer = TlsPeer::shaken(&reactor, &client);
            let record = peer.records(&[b"rested\n"]);
            let (first, rest) = record.split_at(record.len() / 2);
            peer.send(first);
            (peer, rest.to_vec())
        })
        .collect();
    let mut probe = TlsPeer::shaken(&reactor, &client);
    // What the resting peers sent came before this line, on the same
    // machine: it is read by the time the line is answered.
    probe.echoed(b"first\n");
    let before = total(&reactor);
    for round in 0..ROUND_TRIPS {
        probe.echoed(format!("round {round}\n").as_bytes());
    }
    let after = total(&reactor);
    let (turned, unwaited) = (after.turns - before.turns, after.unwaited - before.unwaited);
    assert_eq!(
        unwaited, 0,
        "{unwaited} of {turned} turns did not wait over {ROUND_TRIPS} round trips, {count} \
         peer(s) resting"
    );
    for (peer, rest) in &mut resting {
        peer.send(rest);
        assert_eq!(peer.answer(7), b"rested\n");
    }
    reactor.stop().expect("stopped");
}

#[test]
fn a_peer_that_sends_part_of_a_record_and_rests_costs_no_turn_and_the_rest_completes_it() {
    resting_on_parts_of_records(1);
}

#[test]
fn many_peers_resting_on_parts_of_records_hold_no_thread() {
    resting_on_parts_of_records(32);
}

#[test]
fn records_the_reactor_already_has_are_never_left_lying() {
    // Two records in one send: the session hands over the first alone,
    // and the second -- read ahead and held in the session, or in the
    // socket still -- is served without the peer sending more.
    let (reactor, client) = tls_reactor(None);
    let mut peer = TlsPeer::shaken(&reactor, &client);
    let records = peer.records(&[b"one\n", b"two\n"]);
    peer.send(&records);
    assert_eq!(peer.answer(8), b"one\ntwo\n");
    reactor.stop().expect("stopped");
    // A record past a turn's budget: what the session holds decrypted
    // past a read's room, of which the socket says nothing, is read at the
    // next turn, the peer sending nothing more.
    let (reactor, client) = tls_reactor(Some(16));
    let mut peer = TlsPeer::shaken(&reactor, &client);
    let lines: Vec<u8> = (0..10)
        .flat_map(|line| format!("line {line:02}\n").into_bytes())
        .collect();
    let record = peer.records(&[lines.as_slice()]);
    peer.send(&record);
    assert_eq!(peer.answer(lines.len()), lines);
    assert!(total(&reactor).spent > 0);
    reactor.stop().expect("stopped");
}

/// A connection to the Unix socket at `path`, read and written within
/// [`Timeout::Answer`].
fn connected_at(path: &std::path::Path) -> Uninterrupted<UnixStream> {
    let stream = UnixStream::connect(path).expect("connected");
    Uninterrupted::new(stream, Timeout::Answer.duration())
}

/// The user of the test's own process: the owner of its `/proc`
/// directory.
fn own_user() -> u32 {
    std::fs::metadata("/proc/self").expect("/proc/self").uid()
}

/// Verifies: REQ-SERVING-11. Technique: partition. Oracle: specification.
///
/// A Unix socket the program bound and gave the reactor is served on
/// every thread by the same handlers as TCP, each connection's peer the
/// user the kernel names; the reactor has no TCP address then.
#[test]
fn a_unix_socket_given_is_served_by_the_handlers_of_tcp_and_its_peer_is_a_user() {
    let directory = atomos_testkit::shallow::directory("reactor").expect("a directory");
    let path = directory.path().join("socket");
    let listener = UnixListener::bind(&path).expect("bound");
    let mut config = config(2);
    config.listening = Listening::Given(OwnedFd::from(listener));
    let reactor = Reactor::start(config, Lines::default()).expect("started");
    assert_eq!(reactor.address(), None);
    let mut streams: Vec<_> = (0..8).map(|_| connected_at(&path)).collect();
    for (at, stream) in streams.iter_mut().enumerate() {
        stream
            .write_all(format!("line {at}\n").as_bytes())
            .expect("written");
    }
    for (at, stream) in streams.iter_mut().enumerate() {
        let expected = format!("line {at}\n");
        let mut answer = vec![0; expected.len()];
        stream.read_exact(&mut answer).expect("answered");
        assert_eq!(answer, expected.as_bytes());
    }
    assert_eq!(total(&reactor).accepted, 8);
    reactor.stop().expect("stopped");
    // Its peer, as its handler is told it.
    let listener = UnixListener::bind(directory.path().join("who")).expect("bound");
    let mut who = self::config(1);
    who.listening = Listening::Given(OwnedFd::from(listener));
    let reactor = Reactor::start(who, Who).expect("started");
    let mut stream = connected_at(&directory.path().join("who"));
    stream.write_all(b"who\n").expect("written");
    let mut answer = String::new();
    stream.read_to_string(&mut answer).expect("answered");
    assert_eq!(answer, format!("user {} 0\n", own_user()));
    reactor.stop().expect("stopped");
}

/// Verifies: REQ-SERVING-3. Technique: boundary. Oracle: specification.
///
/// Over a Unix socket a source is a user: one at its bound of
/// connections has the next closed as it comes, counted.
#[test]
fn over_a_unix_socket_a_user_holds_at_most_their_bound_of_connections() {
    let directory = atomos_testkit::shallow::directory("reactor").expect("a directory");
    let path = directory.path().join("socket");
    let mut config = config(2);
    config.listening = Listening::Given(OwnedFd::from(UnixListener::bind(&path).expect("bound")));
    config.bounds.per_source = std::num::NonZeroU32::MIN;
    let reactor = Reactor::start(config, Lines::default()).expect("started");
    let mut held = connected_at(&path);
    held.write_all(b"in\n").expect("written");
    let mut answer = [0; 3];
    held.read_exact(&mut answer).expect("answered");
    let mut refused = connected_at(&path);
    let mut rest = Vec::new();
    refused.read_to_end(&mut rest).expect("closed as it came");
    assert_eq!(rest, b"");
    assert_eq!(total(&reactor).refused_source, 1);
    reactor.stop().expect("stopped");
}

/// Verifies: REQ-SERVING-11. Technique: partition. Oracle: specification.
///
/// A listening TCP socket the program holds -- as systemd hands one -- is
/// waited on by every thread, its connections served, and its address the
/// reactor's.
#[test]
fn a_tcp_socket_given_is_waited_on_by_every_thread() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bound");
    let bound = listener.local_addr().expect("its address");
    let mut config = config(2);
    config.listening = Listening::Given(OwnedFd::from(listener));
    let reactor = Reactor::start(config, Lines::default()).expect("started");
    assert_eq!(reactor.address(), Some(bound));
    let mut streams: Vec<_> = (0..16).map(|_| connected(&reactor)).collect();
    for stream in &mut streams {
        stream.write_all(b"in\nquit\n").expect("written");
    }
    for stream in streams {
        assert_eq!(to_the_end(stream), b"in\n");
    }
    assert_eq!(total(&reactor).accepted, 16);
    reactor.stop().expect("stopped");
}

/// Verifies: REQ-SERVING-11. Technique: partition. Oracle: specification.
///
/// A socket given that is no listening stream socket of TCP or Unix is
/// refused before any thread starts.
#[test]
fn a_socket_given_that_does_not_listen_for_streams_is_refused() {
    let (connected, _other) = UnixStream::pair().expect("a pair");
    let datagrams = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bound");
    for socket in [OwnedFd::from(connected), OwnedFd::from(datagrams)] {
        let mut config = config(1);
        config.listening = Listening::Given(socket);
        assert!(matches!(
            Reactor::start(config, Lines::default()),
            Err(Error::NotListening)
        ));
    }
    // A descriptor of no socket cannot be looked at.
    let (reader, _writer) = std::io::pipe().expect("a pipe");
    let mut config = config(1);
    config.listening = Listening::Given(OwnedFd::from(reader));
    assert!(matches!(
        Reactor::start(config, Lines::default()),
        Err(Error::Kernel {
            call: "getsockopt",
            ..
        })
    ));
}

/// Verifies: REQ-SERVING-12. Technique: fault-injection. Oracle:
/// specification.
///
/// A peer that sends no TLS to a reactor that speaks it fails its
/// handshake: its connection is severed, counted by that cause, and its
/// handler told it failed.
#[test]
fn a_failed_handshake_severs_its_connection_counted_by_its_cause() {
    let (ended, ends) = mpsc::channel();
    let service = Lines {
        ends: Some(ended),
        ..Lines::default()
    };
    let acceptor = Acceptor::self_certified("reactor.test", &[]).expect("an acceptor");
    let mut config = config(1);
    config.tls = Some(acceptor);
    let reactor = Reactor::start(config, service).expect("started");
    let mut stream = connected(&reactor);
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: reactor.test\r\n\r\n")
        .expect("written");
    let ending = ends
        .recv_timeout(Timeout::Answer.duration())
        .expect("its end told");
    assert_eq!(ending, Ending::Failed);
    let counts = total(&reactor);
    assert_eq!(counts.severed(Cause::Handshake), 1);
    assert_eq!(counts.severed.iter().sum::<u64>(), 1);
    reactor.stop().expect("stopped");
}
