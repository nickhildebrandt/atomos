// SPDX-License-Identifier: Apache-2.0

//! The listener's program against decision 0374: a connection is
//! attributed by the address the kernel wrote and by nothing else, a peer
//! that is no instance is refused before a byte is read, one connection an
//! instance and sixteen in all are answered at once, every wait ends with
//! the exchange's deadline, and a connection admitted is answered by the
//! issuer -- or said unanswered where the issuer is not reached.

mod common;

use std::io::{BufReader, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use atomos_instance_channel::{Answer, Reason, Refusal};
use atomos_instance_listener::program::{
    Admission, Bounded, CONNECTIONS, Journal, Unattributed, answer, attributed, dispatched, handed,
    run, taken,
};
use atomos_syscall::net::{
    self, AddressFamily, RecvFlags, Shutdown, SocketAddrAny, SocketAddrUnix, SocketAddrVsock,
    SocketType,
};
use atomos_syscall_process::Errno;
use atomos_testkit::run::Run;

use common::{Asked, asked, called, enrolment, enrolment_asked, sent};

/// A journal whose lines a test reads back.
#[derive(Clone, Default)]
struct Said(Arc<Mutex<Vec<u8>>>);

impl Write for Said {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Said {
    /// What was said so far.
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap_or_else(PoisonError::into_inner)).into_owned()
    }
}

/// The address the kernel writes for a vsock peer: `struct sockaddr_vm`.
fn vsock_peer(cid: u32, port: u32) -> SocketAddrAny {
    let mut bytes = AddressFamily::VSOCK.raw().to_ne_bytes().to_vec();
    bytes.extend_from_slice(&[0, 0]);
    bytes.extend_from_slice(&port.to_ne_bytes());
    bytes.extend_from_slice(&cid.to_ne_bytes());
    bytes.extend_from_slice(&[0; 4]);
    SocketAddrAny::read(&bytes).expect("an address's length")
}

/// Verifies: REQ-IDENTITY-310. Technique: partition. Oracle: specification.
#[test]
fn a_connection_is_an_instance_s_only_by_the_context_id_the_kernel_wrote_above_the_host_s() {
    assert_eq!(
        attributed(vsock_peer(2_145_716_117, 3_095_004_655)),
        Ok(2_145_716_117)
    );
    assert_eq!(attributed(vsock_peer(3, 1024)), Ok(3));
    for cid in [0, 1, 2, u32::MAX] {
        assert_eq!(
            attributed(vsock_peer(cid, 1024)),
            Err(Unattributed::Context { cid })
        );
    }
    // An address of another family, and one cut short of `sockaddr_vm`.
    let unix = SocketAddrAny::read(&[1, 0, b'/', b'x', 0]).expect("short");
    assert_eq!(attributed(unix), Err(Unattributed::Family));
    let mut cut = AddressFamily::VSOCK.raw().to_ne_bytes().to_vec();
    cut.extend_from_slice(&[0; 13]);
    assert_eq!(
        attributed(SocketAddrAny::read(&cut).expect("short")),
        Err(Unattributed::Family)
    );
}

/// Verifies: REQ-IDENTITY-310. Technique: boundary, state-transition. Oracle: specification.
#[test]
fn an_instance_has_one_connection_answered_at_once_and_the_node_sixteen() {
    let admission = Admission::default();
    assert!(admission.admit(3));
    assert!(!admission.admit(3), "a second connection of one instance");
    admission.release(3);
    assert!(admission.admit(3), "again, once the first is answered");
    for cid in 4..3 + u32::try_from(CONNECTIONS).expect("small") {
        assert!(admission.admit(cid), "{cid}");
    }
    assert!(!admission.admit(1_000), "a seventeenth");
    admission.release(4);
    assert!(
        admission.admit(1_000),
        "the sixteenth, once one is answered"
    );
}

/// Verifies: REQ-IDENTITY-310. Technique: boundary. Oracle: observation.
#[test]
fn a_peer_that_sends_nothing_or_too_slowly_is_ended_with_the_exchange_s_deadline() {
    let (ours, _theirs) = UnixStream::pair().expect("a pair");
    let mut passed = Bounded::new(OwnedFd::from(ours), Instant::now());
    let mut buffer = [0_u8; 4];
    assert_eq!(
        passed.read(&mut buffer).map_err(|error| error.kind()),
        Err(std::io::ErrorKind::TimedOut)
    );
    assert_eq!(
        passed.write(b"late").map_err(|error| error.kind()),
        Err(std::io::ErrorKind::TimedOut)
    );
    let (ours, mut theirs) = UnixStream::pair().expect("a pair");
    let started = Instant::now();
    let mut bounded = Bounded::new(OwnedFd::from(ours), started + Duration::from_millis(300));
    theirs.write_all(b"ab").expect("sent");
    assert_eq!(bounded.read(&mut buffer).expect("what came"), 2);
    assert_eq!(bounded.write(b"back").expect("sent"), 4);
    bounded.flush().expect("nothing held");
    // Nothing more comes: the wait ends at the deadline, not before.
    let error = bounded.read(&mut buffer).expect_err("ended");
    assert_eq!(
        error.kind(),
        std::io::ErrorKind::TimedOut,
        "{}",
        atomos_error::said(&error)
    );
    // A peer that takes nothing: once its buffer is full, the write waits
    // for room until the deadline, and no longer.
    let (ours, _taking_nothing) = UnixStream::pair().expect("a pair");
    let filling = Instant::now();
    let mut full = Bounded::new(OwnedFd::from(ours), filling + Duration::from_millis(300));
    let error = full.write_all(&vec![0; 1 << 24]).expect_err("never taken");
    assert_eq!(
        error.kind(),
        std::io::ErrorKind::TimedOut,
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        filling.elapsed() >= Duration::from_millis(300),
        "{:?}",
        filling.elapsed()
    );
    // The peer gone: its end read, and a write refused, never a signal.
    drop(theirs);
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    drop(theirs);
    let mut ended = Bounded::new(
        OwnedFd::from(ours),
        Instant::now() + Duration::from_millis(300),
    );
    assert_eq!(ended.read(&mut buffer).expect("its end"), 0);
    assert_eq!(
        ended.write(b"gone").map_err(|error| error.kind()),
        Err(std::io::ErrorKind::BrokenPipe)
    );
    assert!(
        started.elapsed() >= Duration::from_millis(300),
        "{:?}",
        started.elapsed()
    );
}

/// Verifies: REQ-IDENTITY-310. Technique: scenario. Oracle: specification.
#[test]
fn an_admitted_connection_is_answered_by_the_issuer_and_one_it_cannot_reach_is_said() {
    // The listener connects to the issuer's socket by its path (§5d rule 31).
    let directory = atomos_testkit::shallow::directory("instance-answer").expect("a directory");
    let path = directory.path().join("instance-channel");
    let issuer = UnixListener::bind(&path).expect("the issuer's socket");
    let issuing = std::thread::spawn(move || {
        let (stream, _) = issuer.accept().expect("the listener");
        refused_by_the_issuer(stream)
    });
    let said = Said::default();
    let journal = Journal::new(said.clone());
    let (mut instance, connection) = UnixStream::pair().expect("a pair");
    instance.write_all(&enrolment().encoded()).expect("sent");
    answer(OwnedFd::from(connection), 7, &path, &journal);
    assert_eq!(issuing.join().expect("the issuer"), enrolment_asked(7));
    let mut heard = Vec::new();
    instance.read_to_end(&mut heard).expect("the answer");
    assert_eq!(
        Answer::read(&heard),
        Ok(Answer::Refusal(Refusal {
            reason: Reason::Admission
        }))
    );
    assert!(
        said.text()
            .contains("the instance 7's exchange ended: Answered"),
        "{}",
        said.text()
    );
    // A request that is no frame: the exchange ends early, and says why.
    let issuer = UnixListener::bind(directory.path().join("second")).expect("bound");
    let (mut instance, connection) = UnixStream::pair().expect("a pair");
    instance
        .write_all(b"SSH-2.0-OpenSSH_10.0\r\n")
        .expect("sent");
    answer(
        OwnedFd::from(connection),
        8,
        &directory.path().join("second"),
        &journal,
    );
    drop(issuer);
    assert!(
        said.text()
            .contains("the instance 8's exchange ended early: the instance sent no request"),
        "{}",
        said.text()
    );
    // No issuer there.
    let (_instance, connection) = UnixStream::pair().expect("a pair");
    answer(
        OwnedFd::from(connection),
        9,
        &directory.path().join("none"),
        &journal,
    );
    assert!(
        said.text()
            .contains("the instance 9 is not answered: the issuer at"),
        "{}",
        said.text()
    );
    // An issuer whose queue of connections is full: not reached, and the
    // listener does not wait for room.
    let full = net::socket(AddressFamily::UNIX, SocketType::STREAM, None).expect("made");
    let at = directory.path().join("full");
    net::bind(&full, &SocketAddrUnix::new(&at).expect("short")).expect("bound");
    net::listen(&full, 0).expect("listening");
    let _queued = UnixStream::connect(&at).expect("the one connection it queues");
    let (_instance, connection) = UnixStream::pair().expect("a pair");
    answer(OwnedFd::from(connection), 10, &at, &journal);
    assert!(
        said.text()
            .contains("the instance 10 is not answered: the issuer at"),
        "{}",
        said.text()
    );
}

/// Verifies: REQ-IDENTITY-310. Technique: scenario. Oracle: observation.
/// The kernel's own attribution of a caller of this machine: context ID 1,
/// over the loopback transport. That transport is the kernel module
/// `vsock_loopback`, which the kernel does not load of itself: on a machine
/// without it the connection fails, and the test says what it lacks.
#[test]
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
    let said = Said::default();
    let journal = Journal::new(said.clone());
    // The program is given the issuer's socket by its path (§5d rule 31).
    let directory = atomos_testkit::shallow::directory("instance-node").expect("a directory");
    let issuer = directory.path().join("never-asked");
    let caller = net::socket(AddressFamily::VSOCK, SocketType::STREAM, None).expect("made");
    if let Err(errno) = net::connect(
        &caller,
        &SocketAddrVsock::new(SocketAddrVsock::LOCAL_CID, port),
    ) {
        // Without the loopback transport the call fails `ENODEV`, or goes to
        // the transport to a hypervisor where the machine is a guest.
        let loopback = std::path::Path::new("/sys/module/vsock_loopback").exists();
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
    // The program's step for what its socket's accept answered, here with
    // the address the kernel wrote: the program goes on.
    let admission = Arc::new(Admission::default());
    assert_eq!(
        taken(
            net::accept_from(&listener, net::Waiting::Blocks),
            &admission,
            &issuer,
            &journal
        ),
        None
    );
    // Closed by the listener, nothing answered; it said why before it
    // closed.
    let mut buffer = [0_u8; 8];
    let ended = net::recv(&caller, &mut buffer, RecvFlags::empty());
    assert!(matches!(ended, Ok((0, 0))) || ended.is_err(), "{ended:?}");
    let text = said.text();
    assert!(
        text.contains("a connection is refused: the peer's context ID 1 is no instance's"),
        "{text}"
    );
}

/// Verifies: REQ-IDENTITY-310. Technique: partition. Oracle: observation.
#[test]
fn a_peer_of_another_family_is_refused_and_a_socket_that_fails_ends_the_program() {
    // The test's caller connects to the program's socket by its path, and
    // the program is given the issuer's by its path (§5d rule 31).
    let directory = atomos_testkit::shallow::directory("instance-family").expect("a directory");
    let path = directory.path().join("listening");
    let listener = OwnedFd::from(UnixListener::bind(&path).expect("bound"));
    let held = listener.try_clone().expect("a second descriptor");
    let said = Said::default();
    let journal = Journal::new(said.clone());
    let issuer = directory.path().join("never-asked");
    let program = std::thread::spawn(move || run(Some(listener), &issuer, &journal));
    let mut caller = UnixStream::connect(&path).expect("connected");
    let mut heard = Vec::new();
    caller.read_to_end(&mut heard).expect("closed");
    assert_eq!(heard, Vec::<u8>::new());
    net::shutdown(&held, Shutdown::Read).expect("shut");
    assert_eq!(program.join().expect("the program"), 1);
    let text = said.text();
    assert!(
        text.contains("a connection is refused: the peer has no vsock address"),
        "{text}"
    );
    assert!(text.contains("its socket takes no connection"), "{text}");
    assert_eq!(
        run(
            None,
            std::path::Path::new("/nowhere"),
            &Journal::new(Said::default())
        ),
        1
    );
}

/// Verifies: REQ-IDENTITY-310. Technique: partition. Oracle: specification.
/// What the socket's accept answers: a signal, or a connection its peer
/// ended before it was taken (accept(2)'s `EINTR`, `ECONNABORTED`), is
/// passed over and the program goes on; any other failure ends it, said.
#[test]
fn a_signal_or_a_connection_ended_early_is_passed_over_and_any_other_failure_ends_the_program() {
    let said = Said::default();
    let journal = Journal::new(said.clone());
    let admission = Arc::new(Admission::default());
    let issuer = std::path::Path::new("/nowhere");
    for errno in [Errno::INTR, Errno::CONNABORTED] {
        assert_eq!(
            taken(Err(errno), &admission, issuer, &journal),
            None,
            "{errno}"
        );
    }
    assert_eq!(said.text(), "");
    assert_eq!(
        taken(Err(Errno::BADF), &admission, issuer, &journal),
        Some(1)
    );
    assert!(
        said.text().contains("its socket takes no connection"),
        "{}",
        said.text()
    );
}

/// Verifies: REQ-IDENTITY-311. Technique: partition. Oracle: specification.
/// The socket is the program's only where systemd named this process and
/// handed one (`sd_listen_fds(3)`'s `LISTEN_PID` and `LISTEN_FDS`).
#[test]
fn a_socket_is_taken_only_where_systemd_named_this_process_and_handed_one() {
    assert!(handed(None, Some("1"), 7).is_none(), "started by no socket");
    assert!(
        handed(Some("8"), Some("1"), 7).is_none(),
        "another process's"
    );
    assert!(handed(Some("7"), None, 7).is_none(), "no count");
    assert!(handed(Some("7"), Some("one"), 7).is_none(), "no number");
    // Named, and none handed: nothing is taken.
    assert!(handed(Some("7"), Some("0"), 7).is_none(), "none handed");
}

/// What the issuer a test stands in for is asked on `stream`: one call,
/// answered with a refusal of the instance's admission.
fn refused_by_the_issuer(stream: UnixStream) -> Asked {
    let mut reading = BufReader::new(stream.try_clone().expect("a second descriptor"));
    let heard = asked(&called(&mut reading).expect("a call"));
    let mut writing = stream;
    writing
        .write_all(&sent(
            r#"{"error":"de.ts13.atomos.InstanceIssuer.Refused","parameters":{"reason":"admission"}}"#,
        ))
        .expect("answered");
    heard
}

/// Verifies: REQ-IDENTITY-310. Technique: state-transition. Oracle: specification.
/// Each connection the listener takes: an instance's admitted and answered
/// on a thread of its own, which gives its place back once it has ended;
/// meanwhile a second connection of that instance and a peer that is no
/// instance are closed unread; and where no thread can be made the place
/// is given back and the connection closed, and that said.
#[test]
fn a_connection_taken_is_answered_on_a_thread_of_its_own_or_closed_unread() {
    // The listener connects to the issuer's socket by its path (§5d rule 31).
    let directory = atomos_testkit::shallow::directory("instance-taken").expect("a directory");
    let path = directory.path().join("issuer");
    let issuer = UnixListener::bind(&path).expect("the issuer's socket");
    let said = Said::default();
    let journal = Journal::new(said.clone());
    assert_eq!(format!("{journal:?}"), "Journal");
    let admission = Arc::new(Admission::default());
    let taken = |cid: u32, thread: std::thread::Builder| {
        let (peer, connection) = UnixStream::pair().expect("a pair");
        let answering = dispatched(
            OwnedFd::from(connection),
            vsock_peer(cid, 1024),
            &admission,
            &path,
            &journal,
            thread,
        );
        (peer, answering)
    };
    let (mut instance, answering) = taken(3, std::thread::Builder::new());
    let answering = answering.expect("a thread answers it");
    let mut heard = Vec::new();
    for cid in [3, u32::MAX] {
        let (mut closed, none) = taken(cid, std::thread::Builder::new());
        assert!(none.is_none(), "{cid}");
        closed.read_to_end(&mut heard).expect("closed");
        assert_eq!(heard, Vec::<u8>::new(), "{cid}");
    }
    // The first connection's exchange, to the issuer and back.
    instance.write_all(&enrolment().encoded()).expect("sent");
    let (stream, _) = issuer.accept().expect("the listener");
    assert_eq!(refused_by_the_issuer(stream), enrolment_asked(3));
    let refusal = Answer::Refusal(Refusal {
        reason: Reason::Admission,
    });
    instance.read_to_end(&mut heard).expect("the answer");
    assert_eq!(Answer::read(&heard), Ok(refusal));
    answering.join().expect("the answering thread");
    assert!(admission.admit(3), "its place given back");
    admission.release(3);
    // A thread whose stack no machine has room for is never made.
    let (mut unanswered, none) = taken(4, std::thread::Builder::new().stack_size(1 << 56));
    assert!(none.is_none());
    heard.clear();
    unanswered.read_to_end(&mut heard).expect("closed");
    assert_eq!(heard, Vec::<u8>::new());
    assert!(admission.admit(4), "its place given back");
    let text = said.text();
    for line in [
        "the instance 3 is refused a connection: it has one, or 16 are answered",
        "a connection is refused: the peer's context ID 4294967295 is no instance's",
        "the instance 3's exchange ended: Answered",
        "the instance 4 is not answered: no thread was made for it",
    ] {
        assert!(text.contains(line), "{line}: {text}");
    }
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
