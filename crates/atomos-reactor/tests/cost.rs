// SPDX-License-Identifier: Apache-2.0

//! What serving costs a reactor, counted rather than timed (CONTRIBUTING
//! §5d rule 45): the system calls of a request kept on a TLS connection
//! and of an answer drained over many writes, counted in a trace; and the
//! memory a connection holds that has said nothing, by the slope of the
//! process's anonymous memory over thousands of them.
//!
//! A trace counts the reactor alone: it serves in a child process of this
//! test's own program under `strace -f -c`, and its peer is the test, in
//! the parent, which the trace does not see -- the child says it is ready
//! on its standard output, and stops once the parent closes its standard
//! input. Each count is made twice, for two numbers of requests on one
//! connection: what the child makes besides them -- its start, the
//! handshake, its stop -- is the same in both runs, so the difference is
//! the requests' own, exactly.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::Path;
use std::process::Output;
use std::sync::{Arc, mpsc};

use atomos_cryptography::tls::nonblocking::{Acceptor, Step};
use atomos_cryptography::tls::revocation::{Authority, Checked, Unchecked};
use atomos_cryptography::tls::{Client, Uninterrupted};
use atomos_reactor::{Config, Handler, Io, Listening, Peer, Phase, Reactor, Service, Verdict};
use atomos_syscall::net::{AddressFamily, SocketType, sockopt};
use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, setrlimit};
use atomos_testkit::run::{Answer, Run};
use atomos_testkit::timeout::Timeout;

/// Set in the child: its workload and the directory it says its address
/// and certificate in.
const CHILD: &str = "ATOMOS_REACTOR_COST_CHILD";

/// What the child says once it serves.
const READY: &str = "reactor-ready";

/// The calls counted: the wait, the arming of the timer descriptor, a
/// change of the epoll set, a read, and a send -- a TLS record's, or a
/// plain answer's gathered parts.
const COUNTED: &str = "trace=epoll_pwait2,timerfd_settime,epoll_ctl,read,sendto,sendmsg";

/// The calls [`COUNTED`] names, as the summary names them.
const CALLS: [&str; 6] = [
    "epoll_pwait2",
    "timerfd_settime",
    "epoll_ctl",
    "read",
    "sendto",
    "sendmsg",
];

/// The body of the drained answers: many times what a narrow peer's
/// kernel takes at once.
const DRAINED: usize = 256 << 10;

/// The bytes a narrow peer's receive buffer is asked to hold.
const NARROW: usize = 4 << 10;

/// Each line answered with itself, and then -- where the service has one
/// -- a body held once; idle once answered.
struct Echoed {
    body: Option<Arc<[u8]>>,
}

impl Service for Echoed {
    type Handler = Self;

    fn connected(&self, _thread: usize, _peer: &Peer) -> Self {
        Self {
            body: self.body.clone(),
        }
    }
}

impl Handler for Echoed {
    fn serve(&mut self, io: &mut Io<'_>) -> Verdict {
        while let Some(end) = io.input().iter().position(|&byte| byte == b'\n') {
            let line = io.input()[..=end].to_vec();
            io.consume(line.len());
            io.served();
            let sent = io.send(&line);
            let sent = sent.and_then(|()| {
                self.body
                    .as_ref()
                    .map_or(Ok(()), |body| io.send_shared(body))
            });
            if sent.is_err() {
                return Verdict::Close;
            }
            io.phase(Phase::Idle);
        }
        Verdict::Keep
    }
}

/// A reactor of one thread on the loopback, its connections speaking TLS
/// under `acceptor` where one is given, answering each line -- with a
/// body of [`DRAINED`] bytes where `drained` says.
fn serving(acceptor: Option<Acceptor>, drained: bool) -> Reactor {
    let mut config = Config::new(Listening::Bound(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))));
    let thread = atomos_syscall::thread::gettid().expect("the thread's ID");
    let mine = atomos_syscall::process::sched_getaffinity(thread).expect("the processors");
    config.processors = Some(vec![mine[0]]);
    config.bounds.output = 2 * DRAINED;
    config.tls = acceptor;
    let body = drained.then(|| Arc::from(vec![b'z'; DRAINED]));
    Reactor::start(config, Echoed { body }).expect("started")
}

/// Whether this is the child; where it is, its workload served -- its
/// address and certificate said in its directory, then `ready` called,
/// which says `READY` on its standard output (the child runs with
/// `--nocapture` for it to reach the parent) -- until its standard input
/// closes.
fn in_the_child(ready: impl FnOnce()) -> bool {
    let Ok(asked) = std::env::var(CHILD) else {
        return false;
    };
    let (workload, directory) = asked.split_once(' ').expect("a workload and a directory");
    let directory = Path::new(directory);
    let reactor = match workload {
        "kept" => {
            let acceptor = Acceptor::self_certified("cost.test", &[]).expect("an acceptor");
            std::fs::write(directory.join("certificate"), acceptor.certificate())
                .expect("the certificate said");
            serving(Some(acceptor), false)
        }
        "drained" => serving(None, true),
        _ => panic!("no workload {workload}"),
    };
    let address = reactor.address().expect("a TCP address");
    std::fs::write(directory.join("address"), address.to_string()).expect("the address said");
    ready();
    let mut rest = Vec::new();
    std::io::stdin()
        .read_to_end(&mut rest)
        .expect("the parent's end");
    reactor.stop().expect("stopped");
    true
}

/// `requests` lines asked of the child's reactor in `directory` on one
/// TLS connection, each answered before the next is asked.
fn kept(directory: &Path, requests: usize) {
    let address: SocketAddr = std::fs::read_to_string(directory.join("address"))
        .expect("the address")
        .parse()
        .expect("an address");
    let certificate = std::fs::read(directory.join("certificate")).expect("the certificate");
    let client = Client::trusting_only(
        &certificate,
        Authority::Project,
        Checked::Not(Unchecked::TestAuthority),
    )
    .expect("a client");
    let stream = TcpStream::connect(address).expect("connected");
    let stream = Uninterrupted::new(stream, Timeout::Answer.duration());
    let mut session = client.session("cost.test", stream, &[]).expect("a session");
    assert_eq!(session.handshake().expect("shaken"), Step::Done(()));
    let mut answer = [0; 2];
    for _ in 0..requests {
        assert_eq!(session.write(b"x\n").expect("asked"), Step::Done(2));
        assert_eq!(session.read(&mut answer).expect("answered"), Step::Done(2));
    }
}

/// The bytes the drained peer takes a read: few, so that the reactor --
/// slowed by its trace -- still writes faster than its peer takes, and its
/// answer waits for room between writes.
const PIECE: usize = 64;

/// `requests` lines asked of the child's plain reactor in `directory` on
/// one connection whose receive buffer is narrow, each answer of
/// [`DRAINED`] bytes taken whole, [`PIECE`] bytes a read, before the next
/// is asked: drained over many writes and many waits for room.
fn drained(directory: &Path, requests: usize) {
    let address: SocketAddr = std::fs::read_to_string(directory.join("address"))
        .expect("the address")
        .parse()
        .expect("an address");
    let socket = atomos_syscall::net::socket(AddressFamily::INET, SocketType::STREAM, None)
        .expect("a socket");
    sockopt::set_socket_recv_buffer_size(&socket, NARROW).expect("its receive buffer");
    atomos_syscall::net::connect(&socket, &address).expect("connected");
    let mut stream = Uninterrupted::new(TcpStream::from(socket), Timeout::Answer.duration());
    let mut answer = vec![0; 2 + DRAINED];
    for _ in 0..requests {
        stream.write_all(b"x\n").expect("asked");
        for piece in answer.chunks_mut(PIECE) {
            stream.read_exact(piece).expect("answered");
        }
    }
}

/// The child's reactor run under `program`, given `arguments` before
/// this test's program, serving `requests` of `workload` -- the parent
/// asking them as the child says it is ready -- in `directory`: what it
/// said.
fn under(
    program: &str,
    arguments: &[&OsStr],
    test: &str,
    workload: &'static str,
    requests: usize,
    directory: &Path,
) -> Output {
    let this = std::env::current_exe().expect("this test");
    let place = directory.to_owned();
    let ran = Run::new(program)
        .args(arguments)
        .args([this.as_os_str()])
        .args([
            "--exact",
            test,
            "--ignored",
            "--nocapture",
            "--test-threads",
            "1",
        ])
        .env(CHILD, format!("{workload} {}", directory.display()))
        .answering(move |said| {
            if !said.contains(READY) {
                return Answer::Waiting;
            }
            match workload {
                "kept" => kept(&place, requests),
                _ => drained(&place, requests),
            }
            Answer::Last(String::new())
        })
        .timeout(Timeout::Start)
        .output()
        .expect("run to its end");
    assert!(ran.status.success(), "{ran:?}");
    ran
}

/// The calls of [`COUNTED`] the child's reactor makes serving `requests`
/// of `workload`, its start and stop included, by `strace -f -c`'s
/// summary.
fn traced(test: &str, workload: &'static str, requests: usize) -> BTreeMap<String, u64> {
    let directory = tempfile::tempdir().expect("a directory");
    let summary = directory.path().join("summary");
    let arguments = ["-f", "-c", "-e", COUNTED, "-o"].map(OsStr::new);
    let arguments = [arguments.as_slice(), &[summary.as_os_str()]].concat();
    under(
        "/usr/bin/strace",
        &arguments,
        test,
        workload,
        requests,
        directory.path(),
    );
    let summary = std::fs::read_to_string(&summary).expect("the summary");
    // `% time  seconds  usecs/call  calls  [errors]  syscall`: the calls
    // the fourth column, the call's name the last.
    summary
        .lines()
        .filter_map(|line| {
            let columns: Vec<&str> = line.split_whitespace().collect();
            let calls = columns.get(3)?.parse().ok()?;
            let name = columns.last()?;
            (*name != "total").then(|| ((*name).to_owned(), calls))
        })
        .collect()
}

/// The bytes and blocks the child's reactor allocates in all serving
/// `requests` kept TLS requests, by DHAT's total (`valgrind
/// --tool=dhat`): `Total: <bytes> bytes in <blocks> blocks`.
fn allocated(test: &str, requests: usize) -> (u64, u64) {
    let directory = tempfile::tempdir().expect("a directory");
    let mut kept = OsString::from("--dhat-out-file=");
    kept.push(directory.path().join("dhat.json"));
    let arguments = [OsStr::new("--tool=dhat"), kept.as_os_str()];
    let ran = under(
        "/usr/bin/valgrind",
        &arguments,
        test,
        "kept",
        requests,
        directory.path(),
    );
    let said = String::from_utf8_lossy(&ran.stderr);
    let total = said
        .lines()
        .find_map(|line| line.split_once("Total:").map(|(_, total)| total.to_owned()))
        .expect("DHAT's total");
    let numbers: Vec<u64> = total
        .split_whitespace()
        .filter_map(|word| word.replace(',', "").parse().ok())
        .collect();
    match numbers[..] {
        [bytes, blocks] => (bytes, blocks),
        _ => panic!("no total of bytes and blocks: {total}"),
    }
}

/// How many times each number of requests is traced: a run's own waits
/// and reads, beside its requests', vary by one or two from run to run as
/// the scheduler has it (traces of 2027-01-01 counted 98 to 101 of each
/// for a hundred requests more; which descriptor woke was not found), and
/// the fewest of three runs of each narrows that.
const TRACES: usize = 3;

/// The calls `requests` more of `workload` make: the difference of the
/// fewest calls in [`TRACES`] runs of twice and of once as many.
fn more(test: &str, workload: &'static str, requests: usize) -> BTreeMap<&'static str, u64> {
    let fewest = |requests| {
        let runs: Vec<_> = (0..TRACES)
            .map(|_| traced(test, workload, requests))
            .collect();
        CALLS
            .into_iter()
            .map(|call| {
                let calls = runs
                    .iter()
                    .map(|calls| calls.get(call).copied().unwrap_or(0));
                (call, calls.min().unwrap_or(0))
            })
            .collect::<BTreeMap<_, _>>()
    };
    let (fewer, more) = (fewest(requests), fewest(2 * requests));
    CALLS
        .into_iter()
        .map(|call| (call, more[call].saturating_sub(fewer[call])))
        .collect()
}

/// Verifies: decision 0381 §5 and §6 (one read and one send a request),
/// measurements 0568 and 0591, finding speed-r18-3. Technique: metamorphic, two
/// numbers of requests. Oracle: reference, strace's count of the calls.
///
/// A request kept on a TLS connection, its record whole in the socket,
/// costs the reactor one wait, one `read(2)` -- the session reads ahead --
/// and one send; its deadline moved arms the timer descriptor once at the
/// most (decision 0149's price); the epoll set is not changed. Its breaker
/// is the session that reads a record's header and then its body: two
/// reads a request.
#[test]
#[ignore = "an oracle: needs strace, and the mechanism stage runs it"]
fn a_kept_request_over_tls_costs_one_read_and_one_send_in_a_trace() {
    if in_the_child(|| println!("{READY}")) {
        return;
    }
    let made = more(
        "a_kept_request_over_tls_costs_one_read_and_one_send_in_a_trace",
        "kept",
        100,
    );
    println!("a hundred kept requests more: {made:?}");
    let calls = |call| made[call];
    // One of each a request, give or take the runs' own two ([`TRACES`]);
    // without read-ahead, 200 reads.
    let stray = 98..=102;
    assert!(stray.contains(&calls("epoll_pwait2")), "{made:?}");
    assert!(stray.contains(&calls("read")), "{made:?}");
    assert_eq!(
        (calls("sendto") + calls("sendmsg"), calls("epoll_ctl")),
        (100, 0),
        "{made:?}"
    );
    assert!(calls("timerfd_settime") <= 102, "{made:?}");
}

/// Verifies: REQ-SERVING-16 (the send progress deadline renewed as the
/// kernel takes an answer), finding speed-r18-2. Technique: metamorphic,
/// two numbers of answers. Oracle: reference, strace's count of the calls.
///
/// An answer drained over many writes and many waits for room renews its
/// connection's deadline once a drive in which the kernel took bytes, in
/// the thread's one store of deadlines: however many writes a turn makes,
/// the timer descriptor is armed at most once that turn (decision 0149's
/// price), and the epoll set changed only as an answer begins and ends to
/// wait for room. Measured 2027-01-01: 536 to 568 writes, 166 to 179
/// waits and as many armings, and 18 to 20 changes of the epoll set for
/// ten answers more.
#[test]
#[ignore = "an oracle: needs strace, and the mechanism stage runs it"]
fn an_answer_drained_over_many_writes_arms_the_timer_at_most_once_a_wait_in_a_trace() {
    if in_the_child(|| println!("{READY}")) {
        return;
    }
    let made = more(
        "an_answer_drained_over_many_writes_arms_the_timer_at_most_once_a_wait_in_a_trace",
        "drained",
        10,
    );
    println!("ten drained answers more: {made:?}");
    let writes = made["sendmsg"] + made["sendto"];
    // Many writes an answer: what the kernel holds for the narrow peer is
    // a part of the body.
    assert!(writes >= 10 * 4, "{made:?}");
    // The answers waited for room, and were renewed after it: two waits
    // an answer at the least.
    assert!(made["epoll_pwait2"] >= 10 * 2, "{made:?}");
    assert!(made["timerfd_settime"] <= made["epoll_pwait2"], "{made:?}");
    assert!(made["epoll_ctl"] <= 2 * 10 + 2, "{made:?}");
}

/// Verifies: measurement 0591 (the allocations of a kept TLS request),
/// finding speed-r18-3. Technique: metamorphic, two numbers of requests.
/// Oracle: reference, DHAT's total.
///
/// A request kept on a TLS connection allocates no more blocks than
/// before the session read ahead: seven a request and 33,446 bytes, with
/// read-ahead and without (2027-01-01), OpenSSL's read and write buffers,
/// taken and given back once empty (`SSL_MODE_RELEASE_BUFFERS`), two of
/// them and nearly all of the bytes. Speed-r18 counted 14 blocks and
/// 33,285 bytes on its older base.
#[test]
#[ignore = "a measurement: run it with --ignored when a request's allocations are counted again, with --nocapture where valgrind is installed (measurement 0591)"]
fn a_kept_request_over_tls_s_allocations_are_counted() {
    if in_the_child(|| println!("{READY}")) {
        return;
    }
    let test = "a_kept_request_over_tls_s_allocations_are_counted";
    let (fewer_bytes, fewer_blocks) = allocated(test, 100);
    let (more_bytes, more_blocks) = allocated(test, 200);
    let (bytes, blocks) = (
        more_bytes.saturating_sub(fewer_bytes),
        more_blocks.saturating_sub(fewer_blocks),
    );
    println!(
        "a hundred kept requests more: {blocks} blocks of {bytes} bytes, {} and {} a request",
        blocks / 100,
        bytes / 100
    );
    assert!(blocks <= 7 * 100, "{blocks} blocks");
}

/// The process's anonymous memory, in bytes (`RssAnon` of
/// `/proc/self/status`).
fn anonymous() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").expect("the process's status");
    let line = status
        .lines()
        .find(|line| line.starts_with("RssAnon:"))
        .expect("its anonymous memory");
    let kib: u64 = line
        .split_whitespace()
        .nth(1)
        .and_then(|kib| kib.parse().ok())
        .expect("a number of KiB");
    kib * 1_024
}

/// Each connection told on `told` as it is accepted, and served nothing.
struct Accepted {
    told: mpsc::Sender<()>,
}

impl Service for Accepted {
    type Handler = Echoed;

    fn connected(&self, _thread: usize, _peer: &Peer) -> Echoed {
        let _ = self.told.send(());
        Echoed { body: None }
    }
}

/// The most anonymous memory a TLS connection that has said nothing holds
/// of the reactor's: its own entry, its source in the loop and its
/// deadline -- 895 bytes by DHAT at its peak, 547 by this slope
/// (measurement 0591) -- with the allocator's rounding. A session begun
/// at the accept holds 47.5 KB by DHAT, 17.3 KB by this slope.
const SILENT_MOST: u64 = 4 << 10;

/// Verifies: REQ-SERVING-16 (a TLS session begun at the peer's first
/// bytes), finding speed-r18-8. Technique: boundary, the slope between
/// 1,000 and 4,000 connections. Oracle: specification, the process's own
/// anonymous memory.
///
/// TLS connections that have said nothing hold no session: the process's
/// anonymous memory grows by at most [`SILENT_MOST`] a connection between
/// 1,000 and 4,000 of them held. Its breaker is the session made at the
/// accept: 17,301 bytes a connection (measurement 0591).
#[test]
fn a_tls_connection_that_has_said_nothing_holds_no_session() {
    // Twice the connections' descriptors and the test's own.
    let limit = getrlimit(Resource::Nofile).expect("the descriptors' limit");
    let wanted = 2 * 4_000 + 1_024;
    if limit.current.is_some_and(|current| current < wanted) {
        setrlimit(
            Resource::Nofile,
            Rlimit {
                current: Some(wanted.min(limit.maximum.unwrap_or(wanted))),
                maximum: limit.maximum,
            },
        )
        .expect("the descriptors' limit raised");
    }
    let (told, accepted) = mpsc::channel();
    let acceptor = Acceptor::self_certified("silent.test", &[]).expect("an acceptor");
    let mut config = Config::new(Listening::Bound(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))));
    let thread = atomos_syscall::thread::gettid().expect("the thread's ID");
    let mine = atomos_syscall::process::sched_getaffinity(thread).expect("the processors");
    config.processors = Some(vec![mine[0]]);
    config.tls = Some(acceptor);
    config.bounds.per_source = std::num::NonZeroU32::MIN.saturating_add(8_191);
    let reactor = Reactor::start(config, Accepted { told }).expect("started");
    let address = reactor.address().expect("a TCP address");
    let mut streams = Vec::with_capacity(4_000);
    let mut open = |count: usize| {
        for _ in 0..count {
            streams.push(TcpStream::connect(address).expect("connected"));
        }
        // Told as each is taken in: what the last holds, a few hundred
        // bytes, may come after, a three-thousandth of it in the slope.
        for _ in 0..count {
            accepted
                .recv_timeout(Timeout::Answer.duration())
                .expect("accepted");
        }
        anonymous()
    };
    let at_one = open(1_000);
    let at_four = open(3_000);
    let slope = at_four.saturating_sub(at_one) / 3_000;
    println!("{slope} bytes a silent connection ({at_one} at 1,000, {at_four} at 4,000)");
    assert!(
        slope <= SILENT_MOST,
        "{slope} bytes a connection ({at_one} at 1,000, {at_four} at 4,000)"
    );
    drop(streams);
    reactor.stop().expect("stopped");
}
