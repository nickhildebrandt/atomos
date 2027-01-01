// SPDX-License-Identifier: Apache-2.0

//! The httpcore study's race, case A, on the reactor and on a bare epoll
//! loop of the same interest: HTTP/1.1 over the policy's TLS 1.3,
//! connections kept alive, a small answer, four threads -- the requests a
//! second each serves, the processor time its threads spend a hundred
//! thousand requests, and the reactor held to within 3 % of the bare
//! loop's requests a processor second (decision 0381, measurement 0395).
//! The reactor accepts through atomos-serving's `Accepting`, the one
//! accept step (D-20261226-2153). Each round's figures are said, then
//! each variant's medians. A measurement, run by hand on a quiet machine
//! and recorded with the machine's load (measurements 0395, 0525, 0568);
//! never a gate.
//!
//! Beside the race, what serving large answers and holding silent
//! connections costs (measurement 0591): a fast reader's answers of 64 MiB
//! under a bound on what the kernel holds unsent, its time here and its
//! system calls by `strace -f -c` around the program, in a network
//! namespace whose loopback delays (netem); and silent TLS connections
//! held, for DHAT to count at its peak around the program.

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::os::fd::{AsFd as _, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use atomos_cryptography::tls::nonblocking::{Acceptor, Session, Step};
use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_cryptography::tls::{Client, Uninterrupted};
use atomos_reactor::{Config, Handler, Io, Listening, Peer, Phase, Reactor, Service, Verdict};
use atomos_statistics::Sample;
use atomos_syscall::event::epoll::{self, Event, EventFlags, Events};
use atomos_syscall::net::{self, Waiting, sockopt};
use atomos_syscall::time::Timespec;
use atomos_testkit::timeout::Timeout;

/// How long the load runs, every request of it counted: 64 handshakes
/// are a share of its processor time below a thousandth.
const MEASURED: Duration = Duration::from_secs(10);

/// How many rounds each variant runs, interleaved: the median is kept.
const ROUNDS: usize = 5;

/// The reactor's bar: its requests a processor second at least this share
/// of the bare loop's.
const BAR: f64 = 0.97;

/// The answer's head and body.
const HEAD: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 13\r\n\r\n";
const BODY: &[u8] = b"Hello, world!";

/// Every request answered with the same small page.
struct Page {
    body: Arc<[u8]>,
}

/// One connection of [`Page`].
struct Answering {
    body: Arc<[u8]>,
}

impl Service for Page {
    type Handler = Answering;

    fn connected(&self, _thread: usize, _peer: &Peer) -> Answering {
        Answering {
            body: Arc::clone(&self.body),
        }
    }
}

impl Handler for Answering {
    fn serve(&mut self, io: &mut Io<'_>) -> Verdict {
        while let Some(end) = io.input().windows(4).position(|four| four == b"\r\n\r\n") {
            io.consume(end + 4);
            io.served();
            if io.send(HEAD).is_err() || io.send_shared(&self.body).is_err() {
                return Verdict::Close;
            }
            io.phase(Phase::Idle);
        }
        Verdict::Keep
    }
}

/// The processor time, in seconds, the threads of this process whose
/// names begin with `prefix` spent, from their `stat` in procfs.
fn threads_seconds(prefix: &str) -> f64 {
    let ticks: u64 = std::fs::read_dir("/proc/self/task")
        .expect("the process's threads")
        .filter_map(Result::ok)
        .filter(|task| {
            std::fs::read_to_string(task.path().join("comm"))
                .is_ok_and(|name| name.starts_with(prefix))
        })
        .map(|task| {
            let stat = std::fs::read_to_string(task.path().join("stat")).expect("its stat");
            let after_name = &stat[stat.rfind(')').expect("its name's end") + 2..];
            let fields: Vec<&str> = after_name.split(' ').collect();
            // utime and stime, the stat's 14th and 15th fields.
            fields[11].parse::<u64>().expect("utime") + fields[12].parse::<u64>().expect("stime")
        })
        .sum();
    // The kernel's USER_HZ: a hundred ticks a second on x86-64.
    real(ticks) / 100.0
}

/// A count as a real number.
fn real(count: u64) -> f64 {
    #[expect(
        clippy::cast_precision_loss,
        reason = "a run's counts, exact below 2^53"
    )]
    let real = count as f64;
    real
}

/// A variant of case A's server: its name, and how it is started over an
/// acceptor's TLS.
type Variant = (&'static str, fn(Acceptor) -> Box<dyn Served>);

/// A server of case A on processors 0-3, as one variant runs it.
trait Served {
    /// Where it listens.
    fn address(&self) -> SocketAddr;
    /// The prefix its threads' names begin with.
    fn threads(&self) -> &'static str;
    /// It stopped, its threads ended.
    fn stop(self: Box<Self>);
}

impl Served for Reactor {
    fn address(&self) -> SocketAddr {
        Reactor::address(self).expect("a TCP address")
    }

    fn threads(&self) -> &'static str {
        "reactor-"
    }

    fn stop(self: Box<Self>) {
        Reactor::stop(*self).expect("stopped");
    }
}

/// The reactor serving [`Page`] on processors 0-3 over `acceptor`'s TLS.
fn reactor(acceptor: Acceptor) -> Box<dyn Served> {
    let mut config = Config::new(Listening::Bound(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))));
    config.processors = Some(vec![0, 1, 2, 3]);
    config.tls = Some(acceptor);
    let page = Page {
        body: Arc::from(BODY),
    };
    Box::new(Reactor::start(config, page).expect("started"))
}

/// The bare loop the reactor is held to, as the httpcore prototype's
/// racer ran it with level-triggered input alone: four threads on
/// processors 0-3, each with its own listener of one `SO_REUSEPORT` group
/// and its own epoll instance, waiting for input alone on each
/// connection, a TLS session a connection and the same answer -- and no
/// bound, deadline, pool or count.
struct Bare {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl Served for Bare {
    fn address(&self) -> SocketAddr {
        self.address
    }

    fn threads(&self) -> &'static str {
        "bare-"
    }

    fn stop(self: Box<Self>) {
        // Ordering: Relaxed -- a stop flag that publishes no data: the bare threads poll it
        // at every turn, and the joins below order what they did before this thread goes on.
        self.stop.store(true, Ordering::Relaxed);
        for thread in self.threads {
            thread.join().expect("a bare thread");
        }
    }
}

/// The listener's number among a bare thread's events.
const LISTENER: u64 = u64::MAX;

/// How long a bare thread waits for events at most, so that it sees its
/// stop: a tenth of a second.
const TURN: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 100_000_000,
};

/// The bare loop over `acceptor`'s TLS.
fn bare(acceptor: Acceptor) -> Box<dyn Served> {
    let any = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    // The reactor's own bound on what the kernel holds unsent, as its
    // listeners have it.
    let unsent = atomos_reactor::Bounds::default().unsent;
    let (listeners, address) =
        atomos_reactor::sockets::listeners(any, 4, 1_024, None, unsent).expect("the listeners");
    let acceptor = Arc::new(acceptor);
    let stop = Arc::new(AtomicBool::new(false));
    let threads = listeners
        .into_iter()
        .enumerate()
        .map(|(processor, listener)| {
            let (acceptor, stop) = (Arc::clone(&acceptor), Arc::clone(&stop));
            std::thread::Builder::new()
                .name(format!("bare-{processor}"))
                .spawn(move || {
                    let thread = atomos_syscall::thread::gettid().expect("the thread's ID");
                    atomos_syscall::process::sched_setaffinity(thread, &[processor])
                        .expect("pinned");
                    bare_thread(&acceptor, &listener, &stop);
                })
                .expect("a bare thread")
        })
        .collect();
    Box::new(Bare {
        address,
        stop,
        threads,
    })
}

/// A bare thread's loop on `listener`, until `stop`.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn bare_thread(acceptor: &Acceptor, listener: &OwnedFd, stop: &AtomicBool) {
    let poll = epoll::create().expect("an epoll instance");
    let input = |data| Event {
        flags: EventFlags::IN,
        data,
    };
    epoll::add(&poll, listener, input(LISTENER)).expect("the listener watched");
    let mut connections: Vec<Option<(Session<TcpStream>, Vec<u8>)>> = Vec::new();
    let mut events = Events::with_capacity(256);
    let mut room = vec![0; 16_384];
    let answer = [HEAD, BODY].concat();
    // Ordering: Relaxed -- a stop flag only polled, which publishes no data; a turn's wait
    // is bounded, so the store is seen within a turn or so.
    while !stop.load(Ordering::Relaxed) {
        // An interrupted wait is waited again.
        if epoll::wait(&poll, &mut events, Some(&TURN)).is_err() {
            continue;
        }
        for event in events.iter() {
            if event.data == LISTENER {
                while let Ok((socket, _)) = net::accept_from(listener, Waiting::Returns) {
                    sockopt::set_tcp_nodelay(&socket, true).expect("sent at once");
                    let place = connections.iter().position(Option::is_none);
                    let place = place.unwrap_or_else(|| {
                        connections.push(None);
                        connections.len() - 1
                    });
                    let number = u64::try_from(place).expect("a number");
                    epoll::add(&poll, socket.as_fd(), input(number)).expect("watched");
                    let session = acceptor
                        .session(TcpStream::from(socket))
                        .expect("a session");
                    connections[place] = Some((session, Vec::new()));
                }
                continue;
            }
            let place = usize::try_from(event.data).expect("a place");
            let Some((session, asked)) = connections[place].as_mut() else {
                continue;
            };
            if !answered(session, asked, &mut room, &answer) {
                let socket = session.get_ref().as_fd();
                epoll::delete(&poll, socket).expect("no longer watched");
                connections[place] = None;
            }
        }
    }
}

/// A bare connection's turn: its handshake, or a read and `answer` to
/// each request it completed in `asked` -- whether it goes on.
fn answered(
    session: &mut Session<TcpStream>,
    asked: &mut Vec<u8>,
    room: &mut [u8],
    answer: &[u8],
) -> bool {
    if !session.is_established() {
        return session.handshake().is_ok();
    }
    let count = match session.read(room) {
        Ok(Step::Done(0)) | Err(_) => return false,
        Ok(Step::Wants(_)) => return true,
        Ok(Step::Done(count)) => count,
    };
    asked.extend_from_slice(&room[..count]);
    while let Some(end) = asked.windows(4).position(|four| four == b"\r\n\r\n") {
        asked.drain(..end + 4);
        // One request in flight a connection: an answer of 79 bytes never
        // waits for room in the socket.
        let written = session.write(answer).expect("answered");
        assert_eq!(written, Step::Done(answer.len()), "the answer waited");
    }
    true
}

/// A round's figures: requests a second, processor seconds of the
/// server's threads a hundred thousand requests, and requests a processor
/// second.
type Figures = (f64, f64, f64);

/// One round of case A against `served`: 64 connections of blocking TLS
/// clients on the processors past 3, each asking and reading its answer
/// for [`MEASURED`]. Its figures.
fn round(served: &dyn Served, root: &str) -> Figures {
    let address = served.address();
    // The load on the other processors: the server's four are its own.
    let thread = atomos_syscall::thread::gettid().expect("the thread's ID");
    let others: Arc<[usize]> = atomos_syscall::process::sched_getaffinity(thread)
        .expect("the processors")
        .into_iter()
        .filter(|&processor| processor >= 4)
        .collect();
    let client = Arc::new(
        Client::trusting_only(
            root.as_bytes(),
            atomos_cryptography::tls::revocation::Authority::Project,
            Checked::Not(Unchecked::TestAuthority),
        )
        .expect("a client"),
    );
    let answered = Arc::new(AtomicU64::new(0));
    let seconds_before = threads_seconds(served.threads());
    let started = Instant::now();
    let request = b"GET / HTTP/1.1\r\nHost: race.test\r\n\r\n";
    let loaders: Vec<_> = (0..64)
        .map(|_| {
            let (client, answered, others) = (
                Arc::clone(&client),
                Arc::clone(&answered),
                Arc::clone(&others),
            );
            std::thread::spawn(move || {
                let thread = atomos_syscall::thread::gettid().expect("the thread's ID");
                atomos_syscall::process::sched_setaffinity(thread, &others).expect("pinned");
                let stream = TcpStream::connect(address).expect("connected");
                stream.set_nodelay(true).expect("sent at once");
                let stream = Uninterrupted::new(stream, Timeout::Answer.duration());
                let mut stream = client.connect("race.test", stream).expect("shaken");
                let mut answer = vec![0; HEAD.len() + BODY.len()];
                while started.elapsed() < MEASURED {
                    stream.write_all(request).expect("asked");
                    stream.read_exact(&mut answer).expect("answered");
                    // Ordering: Relaxed -- a count whose own value is all that is read, once
                    // the loaders are joined, which orders their adds before the read.
                    answered.fetch_add(1, Ordering::Relaxed);
                }
            })
        })
        .collect();
    for loader in loaders {
        loader.join().expect("a loader");
    }
    let elapsed = started.elapsed().as_secs_f64();
    let seconds = threads_seconds(served.threads()) - seconds_before;
    // Ordering: Relaxed -- read after every loader is joined, which orders their adds.
    let requests = real(answered.load(Ordering::Relaxed));
    (
        requests / elapsed,
        seconds / requests * 100_000.0,
        requests / seconds,
    )
}

/// The median of each of `figures`' three, by the one definition of a
/// median ([`Sample::median`]): of an odd count of rounds, the processor
/// time a hundred thousand requests and the requests a processor second
/// are the same round's.
fn median(figures: &[Figures]) -> Figures {
    let of = |figure: fn(&Figures) -> f64| {
        let values: Vec<f64> = figures.iter().map(figure).collect();
        Sample::new(&values).expect("rounds, each finite").median()
    };
    (of(|one| one.0), of(|one| one.1), of(|one| one.2))
}

#[test]
#[ignore = "a measurement: run it with --ignored when the reactor's case A is measured again, with --nocapture in a release build on a quiet machine of 16 processors or more (measurements 0395 and 0568)"]
fn case_a_the_reactor_serves_within_three_percent_of_a_bare_epoll_loop() {
    let variants: [Variant; 2] = [
        ("epoll, level-triggered in", bare),
        ("atomos-reactor", reactor),
    ];
    let mut figures = [Vec::new(), Vec::new()];
    println!("| round | variant | requests/s | CPU s / 100k | requests / CPU s |");
    println!("| --- | --- | --- | --- | --- |");
    // Rounds interleave the variants, so that a drift of the machine
    // falls on both.
    for number in 1..=ROUNDS {
        for ((name, start), kept) in variants.iter().zip(&mut figures) {
            let acceptor = Acceptor::self_certified("race.test", &[]).expect("an acceptor");
            let root = acceptor.certificate().to_owned();
            let served = start(acceptor);
            let (rate, spent, per) = round(served.as_ref(), &root);
            println!("| {number} | {name} | {rate:.0} | {spent:.4} | {per:.0} |");
            kept.push((rate, spent, per));
            served.stop();
        }
    }
    let [bare, reactor] = figures.each_ref().map(|kept| median(kept));
    for ((name, _), (rate, spent, per)) in variants.iter().zip([bare, reactor]) {
        println!("| median | {name} | {rate:.0} | {spent:.4} | {per:.0} |");
    }
    let against = (reactor.2 / bare.2 - 1.0) * 100.0;
    println!("the reactor against the bare loop: {against:+.2} %");
    assert!(reactor.2 >= bare.2 * BAR, "{against:+.2} %");
}

/// How long the busy thread is kept from its loop: past every answer the
/// other threads give.
const BUSY: Duration = Duration::from_secs(3);

/// The connections opened at once while one thread is busy.
const BURST: usize = 256;

/// The threads that wait on the socket given.
const GIVEN_THREADS: usize = 4;

/// Each connection echoed byte for byte; the first that thread 0 is told
/// of keeps that thread from its loop for [`BUSY`]. Which thread took each
/// connection is noted, and when the busy thread came back.
#[derive(Default)]
struct Busy {
    kept: AtomicBool,
    taken: std::sync::Mutex<Vec<usize>>,
    back: std::sync::Mutex<Option<Instant>>,
}

/// One connection of [`Busy`]: its bytes sent back.
struct Echo;

/// The reactor's service of a [`Busy`] the test reads too.
struct Busied(Arc<Busy>);

impl Service for Busied {
    type Handler = Echo;

    fn connected(&self, thread: usize, _peer: &Peer) -> Echo {
        let busy = &self.0;
        if let Ok(mut taken) = busy.taken.lock() {
            taken.push(thread);
        }
        if thread == 0 && !busy.kept.swap(true, Ordering::SeqCst) {
            // Busy: the thread works, and its loop waits for nothing.
            let from = Instant::now();
            while from.elapsed() < BUSY {
                std::hint::spin_loop();
            }
            if let Ok(mut back) = busy.back.lock() {
                *back = Some(Instant::now());
            }
        }
        Echo
    }
}

impl Handler for Echo {
    fn serve(&mut self, io: &mut Io<'_>) -> Verdict {
        let came = io.input().to_vec();
        io.consume(came.len());
        if io.send(&came).is_err() {
            return Verdict::Close;
        }
        Verdict::Keep
    }
}

/// Verifies: REQ-SERVING-11. Technique: scenario, one thread of four kept
/// busy as a burst of connections comes. Oracle: observation, against
/// the coordinator's bar of 2026-12-29: no more than half of the
/// connections wait behind the busy thread.
///
/// A socket given to the reactor is waited on by every thread
/// exclusively (`EPOLLEXCLUSIVE`): the kernel wakes one waiting thread a
/// connection. With one thread kept from its loop, the connections that
/// come are taken by the others; those that wait until the busy thread
/// is back are counted, with how the connections spread over the threads.
#[test]
#[ignore = "a measurement: run it with --ignored when the spread over a given socket's threads is measured again, with --nocapture in a release build (measurement 0525)"]
fn a_given_socket_s_connections_pass_a_busy_thread_by() {
    let thread = atomos_syscall::thread::gettid().expect("the thread's ID");
    let mine = atomos_syscall::process::sched_getaffinity(thread).expect("the processors");
    let listener =
        std::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).expect("bound");
    let address = listener.local_addr().expect("its address");
    let mut config = Config::new(Listening::Given(OwnedFd::from(listener)));
    // Every connection comes from the loopback: one source, not held to a
    // share of its own.
    config.bounds.per_source = std::num::NonZeroU32::MAX;
    config.processors = Some((0..GIVEN_THREADS).map(|at| mine[at % mine.len()]).collect());
    let busy = Arc::new(Busy::default());
    let reactor = Reactor::start(config, Busied(Arc::clone(&busy))).expect("started");
    // Thread 0 kept busy by the first connection it takes.
    let mut tries = Vec::new();
    while !busy.kept.load(Ordering::SeqCst) {
        tries.push(TcpStream::connect(address).expect("connected"));
        std::thread::yield_now();
    }
    let before = busy.taken.lock().map_or(0, |taken| taken.len());
    let started = Instant::now();
    let mut streams: Vec<Uninterrupted<TcpStream>> = (0..BURST)
        .map(|_| {
            let mut stream = TcpStream::connect(address).expect("connected");
            stream.write_all(b"x").expect("written");
            Uninterrupted::new(stream, Timeout::Answer.duration())
        })
        .collect();
    let mut answered = Vec::with_capacity(BURST);
    for stream in &mut streams {
        let mut echo = [0; 1];
        stream.read_exact(&mut echo).expect("echoed");
        answered.push(Instant::now());
    }
    let back = busy
        .back
        .lock()
        .ok()
        .and_then(|back| *back)
        .unwrap_or_else(Instant::now);
    let waited = answered.iter().filter(|at| **at >= back).count();
    let mut spread = [0_usize; GIVEN_THREADS];
    if let Ok(taken) = busy.taken.lock() {
        for thread in &taken[before..] {
            spread[*thread] += 1;
        }
    }
    let longest = answered
        .iter()
        .map(|at| at.duration_since(started))
        .max()
        .unwrap_or_default();
    println!(
        "a given socket, {GIVEN_THREADS} threads, thread 0 busy for {BUSY:?}: {BURST} connections, \
         {waited} answered only once it was back; taken by thread {spread:?}; the last answered \
         after {longest:?}"
    );
    drop(streams);
    drop(tries);
    reactor.stop().expect("stopped");
    assert!(
        waited * 2 <= BURST,
        "{waited} of {BURST} waited behind the busy thread"
    );
}

/// What names the bound on unsent bytes a round of the large answers runs
/// under: bytes, or none where it is unset or no number.
const UNSENT_VARIABLE: &str = "ATOMOS_REACTOR_UNSENT";

/// The body of each large answer: 8 MiB held once.
const LARGE: usize = 8 << 20;

/// The large answers a fast reader asks at once.
const LARGE_ANSWERS: usize = 8;

/// A reactor of one thread on the loopback, on the test's first
/// processor, serving `service` -- over TLS under `tls` where it is given
/// -- under the default bounds as `bounds` changes them.
fn one_thread<S: Service>(
    service: S,
    tls: Option<Acceptor>,
    bounds: impl FnOnce(&mut atomos_reactor::Bounds),
) -> Reactor {
    let mut config = Config::new(Listening::Bound(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))));
    let thread = atomos_syscall::thread::gettid().expect("the thread's ID");
    let mine = atomos_syscall::process::sched_getaffinity(thread).expect("the processors");
    config.processors = Some(vec![mine[0]]);
    config.tls = tls;
    bounds(&mut config.bounds);
    Reactor::start(config, service).expect("started")
}

/// Verifies: REQ-SERVING-16 (the unsent bound's price), measurement 0591.
/// Technique: scenario, a fast reader of eight answers of 8 MiB. Oracle:
/// observation, the time taken and strace's count of the calls.
///
/// One thread sends eight answers of 8 MiB to a reader that takes them as
/// fast as it can, the kernel holding at most `ATOMOS_REACTOR_UNSENT`
/// bytes of them unsent (none, where it is unset): how long they take,
/// and, under `strace -f -c`, the sends and waits they cost.
#[test]
#[ignore = "a measurement: run it with --ignored when the unsent bound is chosen again, with --nocapture in a release build, in a network namespace of its own whose loopback delays (netem), once for each bound ATOMOS_REACTOR_UNSENT names, and under strace -f -c for its system calls (measurement 0591)"]
fn large_answers_to_a_fast_reader_are_measured_under_a_bound_on_unsent_bytes() {
    let unsent = std::env::var(UNSENT_VARIABLE)
        .ok()
        .and_then(|bytes| bytes.parse().ok())
        .unwrap_or(std::num::NonZeroU32::MAX);
    let page = Page {
        body: Arc::from(vec![b'z'; LARGE]),
    };
    let reactor = one_thread(page, None, |bounds| {
        bounds.unsent = unsent;
        bounds.output = LARGE_ANSWERS * (LARGE + HEAD.len());
    });
    let stream = TcpStream::connect(reactor.address().expect("an address")).expect("connected");
    let mut stream = Uninterrupted::new(stream, Timeout::Answer.duration());
    let began = Instant::now();
    stream
        .write_all(&b"\r\n\r\n".repeat(LARGE_ANSWERS))
        .expect("asked");
    let mut left = LARGE_ANSWERS * (LARGE + HEAD.len());
    let mut room = vec![0; 1 << 20];
    while left > 0 {
        let want = room.len().min(left);
        let count = stream.read(&mut room[..want]).expect("answered");
        assert!(count > 0, "the answers ended {left} bytes short");
        left -= count;
    }
    let seconds = began.elapsed().as_secs_f64();
    let mebibytes = (LARGE_ANSWERS * LARGE) >> 20;
    println!(
        "unsent bound {unsent}: {mebibytes} MiB in {seconds:.3} s, {:.1} MiB/s",
        f64::from(u32::try_from(mebibytes).unwrap_or(u32::MAX)) / seconds
    );
    reactor.stop().expect("stopped");
}

/// What names how many silent TLS connections a round holds.
const SILENT_VARIABLE: &str = "ATOMOS_REACTOR_SILENT";

/// Each connection told on `told` as it is accepted.
struct Told(std::sync::mpsc::Sender<()>);

impl Service for Told {
    type Handler = Answering;

    fn connected(&self, _thread: usize, _peer: &Peer) -> Answering {
        let _ = self.0.send(());
        Answering {
            body: Arc::from(BODY),
        }
    }
}

/// Verifies: REQ-SERVING-16 (no session for a connection that has said
/// nothing), measurement 0591. Technique: scenario, connections that say
/// nothing. Oracle: observation, DHAT's bytes at the peak.
///
/// A reactor of one thread over TLS holds `ATOMOS_REACTOR_SILENT`
/// connections that have sent nothing, each accepted, while DHAT counts
/// the bytes the process holds at its peak.
#[test]
#[ignore = "a measurement: run it with --ignored when a silent connection's memory is counted again, under valgrind --tool=dhat, once with ATOMOS_REACTOR_SILENT 0 and once 200, the difference at the peak divided by the connections (measurement 0591)"]
fn silent_tls_connections_are_held_for_dhat_to_count_at_its_peak() {
    let silent: usize = std::env::var(SILENT_VARIABLE)
        .ok()
        .and_then(|count| count.parse().ok())
        .unwrap_or(0);
    let (told, accepted) = std::sync::mpsc::channel();
    let acceptor = Acceptor::self_certified("silent.test", &[]).expect("an acceptor");
    let reactor = one_thread(Told(told), Some(acceptor), |bounds| {
        bounds.per_source = std::num::NonZeroU32::MIN.saturating_add(1_023);
    });
    let address = reactor.address().expect("an address");
    let streams: Vec<TcpStream> = (0..silent)
        .map(|_| TcpStream::connect(address).expect("connected"))
        .collect();
    for _ in 0..silent {
        accepted
            .recv_timeout(Timeout::Start.duration())
            .expect("accepted");
    }
    println!("{} silent TLS connections held", streams.len());
    drop(streams);
    reactor.stop().expect("stopped");
}
