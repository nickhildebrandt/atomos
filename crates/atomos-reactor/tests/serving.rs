// SPDX-License-Identifier: Apache-2.0

//! A reactor serving real sockets on the loopback of the test's own
//! network namespace: lines echoed over TCP and over TLS, on every thread
//! and with more than one connection at once; a connection's deadline,
//! its input's bound, its budget of a turn, and its source's bound.

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use atomos_cryptography::tls::nonblocking::{Acceptor, Step};
use atomos_cryptography::tls::{Client, Uninterrupted};
use atomos_reactor::counts::Snapshot;
use atomos_reactor::{Config, Ending, Error, Handler, Io, Phase, Reactor, Service, Verdict};
use atomos_testkit::timeout::Timeout;

/// Each line sent back as it came, and a last one without its newline
/// once the peer ended, with one; `quit` closes the connection. The
/// endings of its connections are counted by kind; where there is one to
/// tell, each time a connection is served is told on `heard`, each ending
/// on `ends`, and each connection dropped -- its source's count given
/// back before it -- on `gone`.
#[derive(Debug, Default)]
struct Lines {
    endings: Arc<Endings>,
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

    fn connected(&self, _thread: usize, _peer: SocketAddr) -> Line {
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
    let mut config = Config::new(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    config.processors = Some((0..threads).map(|at| mine[at % mine.len()]).collect());
    config
}

/// A connection to `reactor`, read and written within
/// [`Timeout::Answer`].
fn connected(reactor: &Reactor) -> Uninterrupted<TcpStream> {
    let stream = TcpStream::connect(reactor.address()).expect("connected");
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
            events: sum.events + counts.events,
            most_events: sum.most_events.max(counts.most_events),
            expired: sum.expired + counts.expired,
            spent: sum.spent + counts.spent,
            refused_buffer: sum.refused_buffer + counts.refused_buffer,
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
    assert_eq!(endings.closed.load(Ordering::SeqCst), 32);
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
    config.bounds.per_source = 2;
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
        Acceptor::self_certified("reactor.test", &[b"h2", b"http/1.1"], None).expect("an acceptor");
    let root = acceptor.certificate().to_owned();
    let mut config = config(2);
    config.tls = Some(acceptor);
    let reactor = Reactor::start(config, Lines::default()).expect("started");
    let client = Client::trusting_only(root.as_bytes()).expect("a client");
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
        Acceptor::self_certified("reactor.test", &[b"h2", b"http/1.1"], None).expect("an acceptor");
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
        .arg(reactor.address().to_string())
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

    fn connected(&self, _thread: usize, _peer: SocketAddr) -> Who {
        Who
    }
}

impl Handler for Who {
    fn serve(&mut self, io: &mut Io<'_>) -> Verdict {
        let asked = io.input().len();
        io.consume(asked);
        let answer = format!("{} {}\n", io.peer(), io.thread());
        let _ = io.send_shared(Arc::from(answer.into_bytes()));
        Verdict::Close
    }
}

#[test]
fn a_reactor_given_no_processors_runs_a_thread_on_each_its_starter_may_run_on() {
    let thread = atomos_syscall::thread::gettid().expect("the thread's ID");
    let mine = atomos_syscall::process::sched_getaffinity(thread).expect("the processors");
    let config = Config::new(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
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
    config.tls = Some(Acceptor::self_certified("reactor.test", &[], None).expect("an acceptor"));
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
    let (heard, hearing) = mpsc::channel();
    let service = Lines {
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
    // The third finds none to read into.
    let mut third = connected(&reactor);
    third.write_all(b"c\n").expect("written");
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

    fn connected(&self, _thread: usize, _peer: SocketAddr) -> Big {
        Big
    }
}

impl Handler for Big {
    fn serve(&mut self, io: &mut Io<'_>) -> Verdict {
        let asked = io.input().len();
        io.consume(asked);
        let _ = io.send_shared(Arc::from(vec![b'z'; BIG]));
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
    let acceptor = Acceptor::self_certified("reactor.test", &[], None).expect("an acceptor");
    let root = acceptor.certificate().to_owned();
    let mut config = config(1);
    // A block holds half of the record the lines come in, and its answers
    // fill the output's bound.
    config.bounds.block = 1_024;
    config.bounds.output = 1_024;
    config.tls = Some(acceptor);
    let reactor = Reactor::start(config, Lines::default()).expect("started");
    let client = Client::trusting_only(root.as_bytes()).expect("a client");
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
