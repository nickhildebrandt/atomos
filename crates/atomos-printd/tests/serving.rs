// SPDX-License-Identifier: Apache-2.0

//! The print service on its socket (decision 0249 as amended on
//! 2026-12-23, roadmap M12.72): each connection admitted as the user the
//! kernel names at its other end, within the service's bounds and each
//! user's; its requests read as HTTP/1.1 reads them -- a body announced by
//! `Expect: 100-continue` waited for, a broken one refused; and the service
//! ending once nobody connected for its idle time and no job is left.
//!
//! Each test names the requirement it verifies, its technique and its
//! oracle.

mod common;

use std::os::unix::net::UnixStream;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, TryRecvError};
use std::time::{Duration, Instant};

use atomos_cryptography::tls::Uninterrupted;
use atomos_ipp::message::{self, Attribute, Value};
use atomos_journal::Priority;
use atomos_journal::message::printd::PRINT_CONNECTION_TURNED_AWAY;
use atomos_journal::message::user_database::USER_DATABASE_NOT_ANSWERING;
use atomos_printd::serving::{self, CONNECTIONS_A_USER, Ended};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_testkit::ipp::{self as simulator, Device, Faults};
use atomos_testkit::timeout::Timeout;
use atomos_user_database::multiplexer::Records;

use common::{
    OnASocket, PAGE, QUICK, Served, alice, alice_named, answered, answered_unread, job_id,
    on_a_socket, posted, print_job, request, status_message,
};

/// How long the service on a socket of a test may go without a connection
/// before it ends.
const IDLE: Duration = Duration::from_millis(300);

/// The end of `serving`, within `within`, as its thread sends it; none
/// where it has not ended.
fn end_of(
    serving: &Receiver<Result<Ended, Errno>>,
    within: Timeout,
) -> Option<Result<Ended, Errno>> {
    serving.recv_timeout(within.duration()).ok()
}

/// Verifies: M12.72 (the service started by its socket ends once nobody
/// connected for its idle time -- and not while a job is left).
/// Technique: state transition of the service's run. Oracle: its end,
/// and whether it ended while a job was left.
#[test]
fn the_service_ends_when_idle_and_not_while_a_job_is_left() {
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost");
    let served = Served::office(&simulated, QUICK);
    let directory = atomos_testkit::shallow::directory("printd-serving")
        .expect("a directory of the test's own");
    let OnASocket {
        socket,
        accounts: _accounts,
        serving,
    } = on_a_socket(&served, directory.path(), alice_named(), IDLE);
    // A job created, its document never sent: a job left.
    let ask = |request| {
        let (status, body) = answered(
            UnixStream::connect(&socket).expect("connected"),
            &posted(&request),
        );
        assert_eq!(status, 200);
        message::read(&body).expect("an answer")
    };
    let id = job_id(&ask(request(0x0005, "office", Vec::new(), Vec::new(), b"")));
    #[expect(
        clippy::disallowed_methods,
        reason = "three quiet spans given the service to end: a step not taken says nothing, so its absence is read after a span"
    )]
    std::thread::sleep(IDLE * 3);
    assert!(
        matches!(serving.try_recv(), Err(TryRecvError::Empty)),
        "a job is left"
    );
    let cancelled = ask(request(
        0x0008,
        "office",
        vec![Attribute::new("job-id", vec![Value::Integer(id)])],
        Vec::new(),
        b"",
    ));
    assert_eq!(cancelled.code, 0x0000);
    assert!(matches!(
        end_of(&serving, Timeout::Answer),
        Some(Ok(Ended::Idle))
    ));
}

/// Verifies: Q-366 and decision 0216 (a caller the kernel names, but no
/// account of the machine is, prints nothing). Technique: equivalence
/// partitioning of callers. Oracle: IPP's client-error-forbidden.
#[test]
fn a_caller_that_is_no_account_of_the_machine_is_refused() {
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost");
    let served = Served::office(&simulated, QUICK);
    let directory = atomos_testkit::shallow::directory("printd-serving")
        .expect("a directory of the test's own");
    let OnASocket {
        socket,
        accounts: _accounts,
        ..
    } = on_a_socket(
        &served,
        directory.path(),
        Records::default(),
        Timeout::Scenario.duration(),
    );
    let (status, body) = answered(
        UnixStream::connect(&socket).expect("connected"),
        &posted(&print_job("office", PAGE)),
    );
    assert_eq!(status, 200);
    let answer = message::read(&body).expect("an answer");
    assert_eq!(answer.code, 0x0401);
    assert_eq!(
        status_message(&answer),
        "the caller is no account of this machine, and prints nothing"
    );
    assert_eq!(simulated.jobs(), []);
}

/// Verifies: decision 0317 point 4 (a user database that does not answer
/// names no account: its caller prints nothing, and the outage is said
/// once, not each connection, and again once it answered in between).
/// Technique: state transition of the database -- failing, answering,
/// failing. Oracle: IPP's client-error-forbidden and successful-ok, and
/// the lines said.
#[test]
fn a_user_database_that_does_not_answer_is_said_once_and_its_callers_print_nothing() {
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost");
    let served = Served::office(&simulated, QUICK);
    let directory = atomos_testkit::shallow::directory("printd-serving")
        .expect("a directory of the test's own");
    let failing = || Records {
        failing: Some("io.systemd.UserDatabase.ServiceNotAvailable".to_owned()),
        ..alice_named()
    };
    let OnASocket {
        socket, accounts, ..
    } = on_a_socket(
        &served,
        directory.path(),
        failing(),
        Timeout::Scenario.duration(),
    );
    let print = || {
        let (status, body) = answered(
            UnixStream::connect(&socket).expect("connected"),
            &posted(&print_job("office", PAGE)),
        );
        assert_eq!(status, 200);
        message::read(&body).expect("an answer").code
    };
    // Each said at the warning level, naming what its callers are counted
    // with.
    let outages = || {
        let said = served.said();
        let outages = said.of(&USER_DATABASE_NOT_ANSWERING);
        for outage in &outages {
            assert_eq!(outage.priority, Priority::Warning);
            assert!(
                outage
                    .text
                    .starts_with("a caller is counted with the users no account names, "),
                "{outage:?}"
            );
        }
        outages.len()
    };
    assert_eq!((print(), print()), (0x0401, 0x0401));
    assert_eq!(outages(), 1, "{:?}", served.said());
    accounts.answer(alice_named());
    assert_eq!(print(), 0x0000);
    assert_eq!(outages(), 1, "{:?}", served.said());
    accounts.answer(failing());
    assert_eq!(print(), 0x0401);
    assert_eq!(outages(), 2, "{:?}", served.said());
}

/// Verifies: M12.72 (each user's connections bounded: one past the bound
/// is answered that the service is busy, said, and closed). Technique:
/// boundary value analysis. Oracle: RFC 9110's 503, and the line said.
#[test]
fn a_connection_past_a_user_s_bound_is_answered_503() {
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost");
    let served = Served::office(&simulated, QUICK);
    let directory = atomos_testkit::shallow::directory("printd-serving")
        .expect("a directory of the test's own");
    let OnASocket {
        socket,
        accounts: _accounts,
        ..
    } = on_a_socket(
        &served,
        directory.path(),
        alice_named(),
        Timeout::Scenario.duration(),
    );
    // Each held open, saying nothing: admitted, and answered in turn.
    let held: Vec<UnixStream> = (0..CONNECTIONS_A_USER)
        .map(|_| UnixStream::connect(&socket).expect("connected"))
        .collect();
    let (status, _) = answered_unread(
        UnixStream::connect(&socket).expect("connected"),
        &posted(&print_job("office", PAGE)),
    );
    assert_eq!(status, 503);
    let uid = atomos_syscall::process::getuid().as_raw();
    // Said as a warning naming the user and the bound.
    let said = served.said();
    let turned = said.of(&PRINT_CONNECTION_TURNED_AWAY);
    assert_eq!(turned.len(), 1, "{said:?}");
    assert_eq!(turned[0].priority, Priority::Warning);
    assert!(
        turned[0].text.contains(&format!(" {uid}'s "))
            && turned[0].text.contains(&format!(" {CONNECTIONS_A_USER} ")),
        "{said:?}"
    );
    drop(held);
    assert_eq!(simulated.jobs(), []);
}

/// Verifies: M12.72 (one connection past a user's bound answered `503`
/// and closed before a byte of it is read): a caller whose request comes
/// only after the close reads the `503` still -- the order
/// `a_connection_past_a_user_s_bound_is_answered_503` meets only where its
/// caller is slower than the service, given here every time. Technique:
/// state transition of a connection -- answered, closed, then written to.
/// Oracle: RFC 9110's 503, and poll(2)'s hang-up once the service has
/// closed its end.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn a_caller_past_its_bound_that_writes_after_the_close_reads_503() {
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost");
    let served = Served::office(&simulated, QUICK);
    let directory = atomos_testkit::shallow::directory("printd-serving")
        .expect("a directory of the test's own");
    let OnASocket {
        socket,
        accounts: _accounts,
        serving: _serving,
    } = on_a_socket(
        &served,
        directory.path(),
        alice_named(),
        Timeout::Scenario.duration(),
    );
    let held: Vec<UnixStream> = (0..CONNECTIONS_A_USER)
        .map(|_| UnixStream::connect(&socket).expect("connected"))
        .collect();
    let late = UnixStream::connect(&socket).expect("connected");
    // Nothing asked for: a hang-up is said unasked, once the service has
    // answered and closed its end.
    let mut polled = [PollFd::new(&late, PollFlags::empty())];
    let ready = atomos_syscall::event::poll(
        &mut polled,
        Some(&Timespec::from(Timeout::Answer.duration())),
    )
    .expect("polled");
    assert_eq!(ready, 1, "the service closes the connection");
    assert!(
        polled[0].revents().contains(PollFlags::HUP),
        "{:?}",
        polled[0].revents()
    );
    let (status, _) = answered_unread(late, &posted(&print_job("office", PAGE)));
    assert_eq!(status, 503);
    drop(held);
    assert_eq!(simulated.jobs(), []);
}

/// Verifies: RFC 9110 section 10.1.1 (a body announced by `Expect:
/// 100-continue` asked for before it is read; a caller gone by then ends
/// its connection). Technique: state transition of a connection. Oracle:
/// the interim answer, the final answer, and the connection's end.
#[test]
fn a_body_announced_with_expect_is_asked_for_and_a_caller_gone_ends_the_connection() {
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost");
    let served = Served::office(&simulated, QUICK);
    let bytes = print_job("office", PAGE).bytes().expect("a request");
    let head = format!(
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/ipp\r\n\
         Expect: 100-continue\r\nContent-Length: {}\r\n\r\n",
        bytes.len()
    );
    // The head first; the body once the service asked for it.
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    let service = std::sync::Arc::clone(&served.service);
    std::thread::spawn(move || serving::connection(&service, &alice(), theirs, serving::QUIET));
    let again = ours.try_clone().expect("a copy");
    let mut ours = Uninterrupted::new(ours, Timeout::Answer.duration());
    std::io::Write::write_all(&mut ours, head.as_bytes()).expect("sent");
    let mut interim = [0; 25];
    std::io::Read::read_exact(&mut ours, &mut interim).expect("asked for the body");
    assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
    let (status, body) = answered(again, &bytes);
    assert_eq!(status, 200);
    assert_eq!(message::read(&body).expect("an answer").code, 0x0000);
    // A caller gone before it is asked for its body: the connection ends.
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    let service = std::sync::Arc::clone(&served.service);
    let (ending, ended) = mpsc::channel::<()>();
    std::thread::spawn(move || {
        // Held until the thread ends, however it ends: the channel's end
        // is the thread's.
        let _ending = ending;
        serving::connection(&service, &alice(), theirs, serving::QUIET);
    });
    let mut ours = ours;
    std::io::Write::write_all(&mut ours, head.as_bytes()).expect("sent");
    drop(ours);
    assert_eq!(
        ended.recv_timeout(Timeout::Answer.duration()),
        Err(RecvTimeoutError::Disconnected),
        "the connection did not end"
    );
}

/// Verifies: M12.72 (a caller saying a request's head a byte now and then
/// holds no connection past one quiet span, though no read waits that
/// long). Technique: error guessing -- the slow head of RFC 9110 section
/// 15.5.9's attack. Oracle: the connection's end within the span, while
/// bytes still come.
#[test]
fn a_head_said_a_byte_at_a_time_ends_its_connection_after_one_quiet_span() {
    let served = Served::new("", "", Vec::new(), QUICK);
    let (mut ours, theirs) = UnixStream::pair().expect("a pair");
    let service = std::sync::Arc::clone(&served.service);
    let started = Instant::now();
    let connection =
        std::thread::spawn(move || serving::connection(&service, &alice(), theirs, IDLE));
    // A byte each third of the span: no read waits for the span, and yet
    // the head never comes whole.
    while !connection.is_finished() {
        assert!(
            started.elapsed() < Timeout::Answer.duration(),
            "the connection did not end"
        );
        if std::io::Write::write_all(&mut ours, b"X").is_err() {
            break;
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "a head's bytes sent a third of a quiet span apart, the test's subject: the connection ends after one quiet span however its bytes trickle"
        )]
        std::thread::sleep(IDLE / 3);
    }
    assert!(started.elapsed() >= IDLE);
}

/// Verifies: decision 0249's bounds (only a request's head and attributes
/// must come within the quiet span; its document streams as its caller
/// writes it, as `generator | lp` writes one, each read bounded alone).
/// Technique: state transition -- a document whose pieces come over twice
/// the span, each within it. Oracle: the job taken, and the document that
/// reached the printer whole.
#[test]
fn a_document_that_streams_slowly_is_printed_whole() {
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost");
    let served = Served::office(&simulated, QUICK);
    let attributes = print_job("office", b"").bytes().expect("a request");
    let head = format!(
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/ipp\r\n\
         Content-Length: {}\r\n\r\n",
        attributes.len() + PAGE.len()
    );
    let (mut ours, theirs) = UnixStream::pair().expect("a pair");
    let service = std::sync::Arc::clone(&served.service);
    std::thread::spawn(move || serving::connection(&service, &alice(), theirs, IDLE));
    std::io::Write::write_all(&mut ours, head.as_bytes()).expect("sent");
    std::io::Write::write_all(&mut ours, &attributes).expect("sent");
    // Four pieces, half a span apart: twice the span in all.
    for piece in PAGE.chunks(PAGE.len().div_ceil(4)) {
        #[expect(
            clippy::disallowed_methods,
            reason = "a document's pieces sent half a quiet span apart, the test's subject: a document that streams slowly is printed whole"
        )]
        std::thread::sleep(IDLE / 2);
        std::io::Write::write_all(&mut ours, piece).expect("sent");
    }
    let (status, body) = answered(ours, b"");
    assert_eq!(status, 200);
    let answer = message::read(&body).expect("an answer");
    assert_eq!(answer.code, 0x0000);
    assert_eq!(
        served.over(job_id(&answer), Timeout::Answer).state,
        atomos_printd::jobs::State::Completed
    );
    assert_eq!(simulated.jobs()[0].document, PAGE);
}

/// Verifies: RFC 8010 section 3.1.1 (a request framed whole whose header
/// breaks the encoding -- a request number past 2^31 - 1 -- refused).
/// Technique: boundary value analysis. Oracle: RFC 9110's 400.
#[test]
fn a_request_framed_whole_but_numbered_past_the_encoding_is_refused_400() {
    let served = Served::new("", "", Vec::new(), QUICK);
    let mut sent = b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/ipp\r\n\
          Content-Length: 9\r\n\r\n"
        .to_vec();
    sent.extend_from_slice(&[2, 0, 0, 0x0B, 0x80, 0, 0, 0, 0x03]);
    let (status, _) = served.http(&alice(), &sent);
    assert_eq!(status, 400);
}

/// Verifies: RFC 9112 section 7.1 (a body whose chunk's size is no number
/// refused). Technique: error guessing. Oracle: RFC 9110's 400.
#[test]
fn a_body_whose_chunks_are_broken_is_refused_400() {
    let served = Served::new("", "", Vec::new(), QUICK);
    let (status, _) = served.http(
        &alice(),
        b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/ipp\r\n\
          Transfer-Encoding: chunked\r\n\r\nzz\r\n",
    );
    assert_eq!(status, 400);
}
