// SPDX-License-Identifier: Apache-2.0

//! One exchange with one server, held to its contract against servers of
//! the test's own on the loopback: an answer taken where it is the one to
//! the query; a datagram of another id, of another question or of no
//! message at all passed over until the deadline; an answer cut short
//! asked again over TCP; silence given up on at the deadline; over a
//! stream, an answer to another query refused.
//!
//! Technique: equivalence classes of what a server sends back, one server
//! for each. Oracle: the crate's contract, which RFC 1035 sections 4.1.1
//! and 4.2.2, RFC 7766 section 5 and RFC 5452 section 9.1 state.

use std::io::{Cursor, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};
use std::time::{Duration, Instant};

use atomos_dns::edns::{Edns, RCODE_BADVERS};
use atomos_dns::message::{
    self, CLASS_IN, Data, Flag, Flags, Message, OPCODE_QUERY, OPCODE_UPDATE, Question,
    RCODE_FORMERR, RCODE_NOTIMP, RCODE_NXDOMAIN, RCODE_REFUSED, RCODE_SERVFAIL, Record, TYPE_A,
};
use atomos_dns_exchange::{Answer, Unanswered, ask, ask_on, ask_over_tcp};
use atomos_testkit::timeout::Timeout;

/// How long an exchange with a server that answers may take: a server of
/// the test's own answering ([`Timeout::Answer`]), far longer than the
/// loopback needs, as it ends at the answer.
const PATIENCE: Duration = Timeout::Answer.duration();

/// How long an exchange with a server that never answers is given: short,
/// as each such test waits all of it.
const SHORT: Duration = Duration::from_millis(300);

/// The address every answer of a server here gives.
const GIVEN: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

/// A query for `Time.Example`'s address, under `id`, its name in mixed case
/// as a client that varies its case (DNS 0x20) asks.
fn query(id: u16) -> Vec<u8> {
    Message {
        id,
        flags: Flags::default().with(Flag::RecursionDesired, true),
        questions: vec![Question {
            name: "Time.Example".parse().expect("a name"),
            kind: TYPE_A,
            class: CLASS_IN,
        }],
        ..Message::default()
    }
    .bytes()
    .expect("a query")
}

/// What a server sends back to a query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reply {
    /// The answer: the query's id and question, the address [`GIVEN`].
    Answer,
    /// The answer, its question's name in lower case: the same question.
    LowerCased,
    /// The answer under another id.
    OtherId,
    /// The answer to another question.
    OtherQuestion,
    /// The query itself sent back: no response.
    Echoed,
    /// Bytes that are no message.
    Noise,
    /// The query's id and the response bit, and then bytes that do not
    /// read, without the TC bit.
    Broken,
    /// The answer, cut short within its record and the TC bit set.
    Truncated,
    /// The TC bit set and no record: a whole message that says there was
    /// more.
    TruncatedWhole,
    /// A refusal that echoes no question: FORMERR.
    Refused,
}

impl Reply {
    /// The bytes it is, to `query`.
    fn to(self, query: &[u8]) -> Vec<u8> {
        let asked = message::read(query).expect("a query");
        let mut reply = Message::reply_to(&asked);
        let owner = asked.questions[0].name.clone();
        reply.answers.push(Record {
            name: owner,
            class: CLASS_IN,
            ttl: 60,
            data: Data::Address4(GIVEN),
        });
        match self {
            Self::Answer => {}
            Self::LowerCased => {
                reply.questions[0].name = reply.questions[0].name.lowercased();
            }
            Self::OtherId => reply.id = reply.id.wrapping_add(1),
            Self::OtherQuestion => {
                reply.questions[0].name = "another.example".parse().expect("a name");
            }
            Self::Echoed => return query.to_vec(),
            Self::Noise => return b"no message".to_vec(),
            Self::Broken => {
                let mut bytes = reply.bytes().expect("an answer");
                bytes.truncate(bytes.len() - 1);
                return bytes;
            }
            Self::Truncated => {
                reply.flags = reply.flags.with(Flag::Truncated, true);
                let mut bytes = reply.bytes().expect("an answer");
                bytes.truncate(bytes.len() - 2);
                return bytes;
            }
            Self::TruncatedWhole => {
                reply.flags = reply.flags.with(Flag::Truncated, true);
                reply.answers.clear();
            }
            Self::Refused => {
                reply.questions.clear();
                reply.answers.clear();
                reply.flags = reply.flags.with_rcode(RCODE_FORMERR);
            }
        }
        reply.bytes().expect("an answer")
    }
}

/// A server on a UDP port of the loopback that answers the first datagram
/// it receives with each of `replies`, in order; its address.
fn over_udp(socket: UdpSocket, replies: Vec<Reply>) -> SocketAddr {
    let address = socket.local_addr().expect("its address");
    std::thread::spawn(move || {
        let mut asked = vec![0_u8; 512];
        let Ok((length, peer)) = socket.recv_from(&mut asked) else {
            return;
        };
        for reply in replies {
            let _ = socket.send_to(&reply.to(&asked[..length]), peer);
        }
    });
    address
}

/// A server on a TCP port of the loopback that answers the first query of
/// its first connection with `reply`, or ends the connection without a
/// word where there is none.
#[expect(
    clippy::disallowed_methods,
    reason = "the test plays the server at the other end and accepts its own client, granted to \
              this file of tests alone (D-20261231-1857-2) until 01-tcpaccepting brings an \
              accept a test can use"
)]
fn over_tcp(listener: TcpListener, reply: Option<Reply>) -> SocketAddr {
    let address = listener.local_addr().expect("its address");
    std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let Ok(Some(asked)) = atomos_dns::tcp::read(&mut stream) else {
            return;
        };
        if let Some(reply) = reply {
            let _ = atomos_dns::tcp::write(&mut stream, &reply.to(&asked));
        }
    });
    address
}

/// A UDP socket and a TCP listener of the loopback on one port number, as
/// a server listens on both: the listener's number taken by the datagram
/// socket. Another test may hold that number for UDP already, so another
/// listener is tried where it does (`EADDRINUSE`), a few times.
fn both() -> (UdpSocket, TcpListener) {
    for _ in 0..16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener");
        let address = listener.local_addr().expect("its address");
        match UdpSocket::bind(address) {
            Ok(socket) => return (socket, listener),
            // Another test's datagram socket holds the number: another try.
            Err(error) => assert_eq!(error.kind(), ErrorKind::AddrInUse, "a socket of UDP"),
        }
    }
    panic!("no port number free for both UDP and TCP in 16 tries");
}

/// A datagram socket of the loopback's.
fn datagram_socket() -> UdpSocket {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a socket")
}

/// The addresses an answer gives.
fn given(answer: &Answer) -> Vec<Ipv4Addr> {
    answer
        .message
        .answers
        .iter()
        .filter_map(|record| match record.data {
            Data::Address4(address) => Some(address),
            _ => None,
        })
        .collect()
}

/// An answer over UDP is taken, read, and with the bytes the server sent.
/// Technique: equivalence partitioning, the answer that matches. Oracle:
/// RFC 1035 section 4.1.1 (the id copied into the response).
#[test]
fn an_answer_over_udp_is_taken_with_its_bytes() {
    let server = over_udp(datagram_socket(), vec![Reply::Answer]);
    let asked = query(0x1234);
    let answer = ask(server, &asked, Instant::now() + PATIENCE).expect("answered");
    assert_eq!(given(&answer), [GIVEN]);
    assert_eq!(answer.message.id, 0x1234);
    assert_eq!(
        answer.bytes,
        Reply::Answer.to(&asked),
        "as the server sent it"
    );
    assert_eq!(
        message::read(&answer.bytes).expect("it reads"),
        answer.message
    );
}

/// An answer whose question differs from the query's in ASCII case alone
/// is the answer. Technique: equivalence partitioning, case. Oracle: RFC
/// 4343 section 3 (names compare without regard to case).
#[test]
fn an_answer_whose_question_differs_in_case_alone_is_the_answer() {
    // RFC 4343: a name compares without regard to ASCII case.
    let server = over_udp(datagram_socket(), vec![Reply::LowerCased]);
    let answer = ask(server, &query(7), Instant::now() + PATIENCE).expect("answered");
    assert_eq!(given(&answer), [GIVEN]);
}

/// Datagrams that answer nothing asked are passed over until the answer
/// comes. Technique: equivalence partitioning, one class of stray a
/// datagram. Oracle: RFC 5452 section 9.1 (a response matched by id,
/// question and source).
#[test]
fn datagrams_that_answer_nothing_asked_are_passed_over_until_the_answer() {
    // RFC 5452 section 9.1: another id, another question, the query sent
    // back and bytes that are no message are none of the answer.
    let server = over_udp(
        datagram_socket(),
        vec![
            Reply::OtherId,
            Reply::OtherQuestion,
            Reply::Echoed,
            Reply::Noise,
            Reply::Answer,
        ],
    );
    let answer = ask(server, &query(9), Instant::now() + PATIENCE).expect("answered");
    assert_eq!(given(&answer), [GIVEN]);
    assert_eq!(answer.message.questions[0].name.to_string(), "Time.Example");
}

/// A server that sends nothing that answers is given up on at the
/// deadline, and the wait is the deadline's: counted in the asking
/// thread's own time, so that no load on the machine reaches the bound
/// (§5d rule 45). Technique: equivalence partitioning, silence and strays
/// alone. Oracle: the crate's contract (no retry, the caller's deadline).
#[test]
fn nothing_that_answers_is_given_up_on_at_the_deadline() {
    for replies in [Vec::new(), vec![Reply::OtherId], vec![Reply::OtherQuestion]] {
        let server = over_udp(datagram_socket(), replies.clone());
        let (asked, took) =
            atomos_testkit::own_time::own_time(|| ask(server, &query(11), Instant::now() + SHORT));
        match asked {
            Err(Unanswered::Unreached(error)) => {
                assert_eq!(error.kind(), ErrorKind::TimedOut, "{replies:?}");
            }
            other => panic!("{replies:?}: {other:?}"),
        }
        assert!(took < SHORT * 2, "{replies:?}: it waited {took:?}");
    }
}

/// A response under the query's id that does not read is refused, not
/// waited past. Technique: error guessing, a message cut by one byte.
/// Oracle: the crate's contract ([`Unanswered::Unreadable`]).
#[test]
fn an_answer_with_the_query_s_id_that_does_not_read_is_refused() {
    let server = over_udp(datagram_socket(), vec![Reply::Broken]);
    match ask(server, &query(13), Instant::now() + PATIENCE) {
        Err(Unanswered::Unreadable(error)) => {
            assert_eq!(error.fault, atomos_dns::Fault::DataPastEnd);
        }
        other => panic!("{other:?}"),
    }
}

/// An answer cut short, whether within a record or between records, is
/// asked again over TCP. Technique: equivalence partitioning, where the
/// cut falls. Oracle: RFC 7766 section 5 and RFC 2181 section 9.
#[test]
fn an_answer_cut_short_is_asked_again_over_tcp() {
    // RFC 7766 section 5: a datagram that says it was cut, whether the cut
    // ends within a record (RFC 2181 section 9), so that it does not read,
    // or between records.
    for cut in [Reply::Truncated, Reply::TruncatedWhole] {
        let (socket, listener) = both();
        let _over_tcp = over_tcp(listener, Some(Reply::Answer));
        let server = over_udp(socket, vec![cut]);
        let answer = ask(server, &query(15), Instant::now() + PATIENCE).expect("answered");
        assert_eq!(given(&answer), [GIVEN], "{cut:?}");
        assert!(!answer.message.flags.has(Flag::Truncated), "{cut:?}");
    }
}

/// A server of IPv6 is asked from a socket of IPv6. Technique: equivalence
/// partitioning, the address family. Oracle: the crate's contract (a port
/// of the server's family).
#[test]
fn a_server_of_ipv6_is_asked_from_ipv6() {
    let socket = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).expect("a socket on ::1");
    let server = over_udp(socket, vec![Reply::Answer]);
    let answer = ask(server, &query(29), Instant::now() + PATIENCE).expect("answered");
    assert_eq!(given(&answer), [GIVEN]);
}

/// A refusal that echoes no question is the answer, as a server that
/// cannot read the question cannot echo it. Technique: equivalence
/// partitioning, the response code. Oracle: RFC 1035 section 4.1.1
/// (FORMERR) and the crate's contract.
#[test]
fn a_refusal_that_echoes_no_question_is_the_answer() {
    let server = over_udp(datagram_socket(), vec![Reply::Refused]);
    let answer = ask(server, &query(17), Instant::now() + PATIENCE).expect("answered");
    assert_eq!(answer.message.flags.rcode(), RCODE_FORMERR);
    assert_eq!(answer.message.questions, Vec::<Question>::new());
}

/// A reply that echoes no question holds no record: one that does --
/// BADVERS, whose header says NOERROR, with an address beside it -- is no
/// answer, as a caller that reads the header's code would take its address
/// though nothing held it to the question asked. Technique: error
/// guessing, a forged refusal. Oracle: the crate's contract.
#[test]
fn a_reply_that_echoes_no_question_holds_no_record() {
    let asked = query(39);
    let mut reply = Message::reply_to(&message::read(&asked).expect("a query"));
    reply.questions.clear();
    reply.answers.push(Record {
        name: "Time.Example".parse().expect("a name"),
        class: CLASS_IN,
        ttl: 60,
        data: Data::Address4(GIVEN),
    });
    let edns = Edns {
        payload: 1232,
        extended_rcode: 1,
        version: 0,
        dnssec_ok: false,
        attributes: Vec::new(),
    };
    reply.additionals.push(edns.record().expect("an OPT"));
    let mut framed = Vec::new();
    atomos_dns::tcp::write(&mut framed, &reply.bytes().expect("a reply")).expect("framed");
    let mut stream = Stream {
        written: Vec::new(),
        read: Cursor::new(framed),
    };
    assert!(matches!(
        ask_on(&mut stream, &asked),
        Err(Unanswered::Unasked)
    ));
}

/// A reply that echoes no question is the answer where its code is one of
/// a server that could not read the query -- FORMERR, NOTIMP -- and no
/// answer where it is one a server says of a question it read: a forged
/// name's absence, a failure or a refusal, held to the id alone. Technique:
/// decision table, the header's response code. Oracle: RFC 1035 section
/// 4.1.1 and the crate's contract.
#[test]
fn only_a_server_that_could_not_read_the_query_echoes_no_question() {
    let asked = query(41);
    let reply = |rcode: u8| {
        let mut reply = Message::reply_to(&message::read(&asked).expect("a query"));
        reply.questions.clear();
        reply.flags = reply.flags.with_rcode(rcode);
        let mut framed = Vec::new();
        atomos_dns::tcp::write(&mut framed, &reply.bytes().expect("a reply")).expect("framed");
        Stream {
            written: Vec::new(),
            read: Cursor::new(framed),
        }
    };
    for unread in [RCODE_FORMERR, RCODE_NOTIMP] {
        let answer = ask_on(&mut reply(unread), &asked).expect("the answer");
        assert_eq!(answer.message.flags.rcode(), unread);
    }
    for read in [RCODE_SERVFAIL, RCODE_NXDOMAIN, RCODE_REFUSED] {
        assert!(
            matches!(ask_on(&mut reply(read), &asked), Err(Unanswered::Unasked)),
            "{read}"
        );
    }
}

/// Over TCP, the answer is taken and an answer to another query refused:
/// a stream holds one exchange, so nothing is passed over. Technique:
/// equivalence partitioning, the same classes as over UDP. Oracle: RFC
/// 1035 section 4.2.2 and RFC 7766 section 7.
#[test]
fn an_answer_over_tcp_is_taken_and_another_query_s_refused() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener");
    let server = over_tcp(listener, Some(Reply::Answer));
    let answer = ask_over_tcp(server, &query(19), Instant::now() + PATIENCE).expect("answered");
    assert_eq!(given(&answer), [GIVEN]);

    for reply in [Reply::OtherId, Reply::OtherQuestion, Reply::Echoed] {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener");
        let server = over_tcp(listener, Some(reply));
        assert!(
            matches!(
                ask_over_tcp(server, &query(21), Instant::now() + PATIENCE),
                Err(Unanswered::Unasked)
            ),
            "{reply:?}"
        );
    }
}

/// A connection the server ends without an answer is said so. Technique:
/// error guessing. Oracle: the crate's contract
/// ([`Unanswered::Unreached`], `UnexpectedEof`).
#[test]
fn a_connection_ended_without_an_answer_is_said_so() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener");
    let server = over_tcp(listener, None);
    match ask_over_tcp(server, &query(23), Instant::now() + PATIENCE) {
        Err(Unanswered::Unreached(error)) => {
            assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
            assert_eq!(
                error.to_string(),
                "the server ended the connection without an answer"
            );
        }
        other => panic!("{other:?}"),
    }
}

/// A query that is no message is refused before anything is sent.
/// Technique: equivalence partitioning, invalid input. Oracle: the crate's
/// contract ([`Unanswered::Query`]).
#[test]
fn a_query_that_is_no_message_is_refused_and_nothing_sent() {
    let socket = datagram_socket();
    let server = socket.local_addr().expect("its address");
    let refused = ask(server, b"no query", Instant::now() + PATIENCE);
    assert!(matches!(refused, Err(Unanswered::Query(_))), "{refused:?}");
    // Nothing arrived: the socket has no datagram waiting.
    socket.set_nonblocking(true).expect("non-blocking");
    let mut buffer = [0_u8; 16];
    assert_eq!(
        socket.recv(&mut buffer).expect_err("nothing").kind(),
        ErrorKind::WouldBlock
    );
}

/// A deadline already passed asks nobody, over UDP or TCP. Technique:
/// boundary value, the deadline now. Oracle: the crate's contract (every
/// step under the caller's deadline).
#[test]
fn a_deadline_already_passed_asks_nobody() {
    let socket = datagram_socket();
    let server = socket.local_addr().expect("its address");
    for asked in [
        ask(server, &query(25), Instant::now()),
        ask_over_tcp(server, &query(25), Instant::now()),
    ] {
        match asked {
            Err(Unanswered::Unreached(error)) => {
                assert_eq!(error.kind(), ErrorKind::TimedOut);
                assert_eq!(
                    error.to_string(),
                    "the deadline passed with no answer from the server"
                );
            }
            other => panic!("{other:?}"),
        }
    }
}

/// A stream a test writes into and reads from: what is written kept, what
/// is read the bytes it was given.
struct Stream {
    written: Vec<u8>,
    read: Cursor<Vec<u8>>,
}

impl Read for Stream {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, std::io::Error> {
        self.read.read(buffer)
    }
}

impl Write for Stream {
    fn write(&mut self, buffer: &[u8]) -> Result<usize, std::io::Error> {
        self.written.write(buffer)
    }

    fn flush(&mut self) -> Result<(), std::io::Error> {
        Ok(())
    }
}

/// On a stream of the caller's the query is written after its length and
/// the answer read after its own; an answer that does not read and a query
/// that is no message are refused. Technique: equivalence partitioning.
/// Oracle: RFC 1035 section 4.2.2.
#[test]
fn a_query_on_a_stream_of_the_caller_s_is_framed_and_its_answer_read() {
    let asked = query(27);
    let mut framed = Vec::new();
    atomos_dns::tcp::write(&mut framed, &Reply::Answer.to(&asked)).expect("framed");
    let mut stream = Stream {
        written: Vec::new(),
        read: Cursor::new(framed),
    };
    let answer = ask_on(&mut stream, &asked).expect("answered");
    assert_eq!(given(&answer), [GIVEN]);
    let mut sent = Vec::new();
    atomos_dns::tcp::write(&mut sent, &asked).expect("framed");
    assert_eq!(stream.written, sent, "the query after its length");

    let mut stream = Stream {
        written: Vec::new(),
        read: Cursor::new(vec![0, 4, 1, 2, 3, 4]),
    };
    assert!(matches!(
        ask_on(&mut stream, &asked),
        Err(Unanswered::Unreadable(_))
    ));
    assert!(matches!(
        ask_on(&mut stream, b"no query"),
        Err(Unanswered::Query(_))
    ));
}

/// Every refusal says what it is in words. Technique: equivalence
/// partitioning, one refusal a variant. Oracle: the crate's contract.
#[test]
fn every_refusal_says_what_it_is() {
    let error = atomos_dns::Error::new(0, atomos_dns::Fault::HeaderCutShort);
    for (refusal, said) in [
        (Unanswered::Query(error), "the query is no DNS message"),
        (
            Unanswered::Unreached(std::io::Error::from(ErrorKind::TimedOut)),
            "the server could not be asked, or gave no answer in time",
        ),
        (
            Unanswered::Unreadable(error),
            "the server's answer is no DNS message",
        ),
        (Unanswered::Unasked, "the server answered another query"),
    ] {
        assert_eq!(refusal.to_string(), said);
    }
}

/// An answer to an update may leave its zone section out (RFC 2136 section
/// 3.8), and is taken without it; an answer to a query that says NOERROR
/// and echoes no question is no answer to it. Technique: decision table,
/// the opcode asked against the response code. Oracle: RFC 2136 section
/// 3.8 and RFC 1035 section 4.1.1.
#[test]
fn an_update_s_answer_without_its_zone_is_taken_and_a_query_s_is_not() {
    let reply = |opcode: u8| {
        let mut asked = message::read(&query(31)).expect("a query");
        asked.flags = asked.flags.with_opcode(opcode);
        let mut reply = Message::reply_to(&asked);
        reply.questions.clear();
        let mut framed = Vec::new();
        atomos_dns::tcp::write(&mut framed, &reply.bytes().expect("an answer")).expect("framed");
        (asked.bytes().expect("a query"), framed)
    };
    let (asked, framed) = reply(OPCODE_UPDATE);
    let mut stream = Stream {
        written: Vec::new(),
        read: Cursor::new(framed),
    };
    let answer = ask_on(&mut stream, &asked).expect("answered");
    assert_eq!(answer.message.flags.opcode(), OPCODE_UPDATE);

    let (asked, framed) = reply(OPCODE_QUERY);
    let mut stream = Stream {
        written: Vec::new(),
        read: Cursor::new(framed),
    };
    assert!(matches!(
        ask_on(&mut stream, &asked),
        Err(Unanswered::Unasked)
    ));
}

/// One deadline holds the whole exchange: an answer cut short over UDP is
/// asked again over TCP, and a server that takes the connection and then
/// says nothing is given up on at the caller's deadline -- not at a bound
/// of the TCP step's own. Technique: error guessing, a server whose stream
/// falls silent. Oracle: the crate's contract (every step under the
/// caller's deadline) and RFC 7766 section 5.
#[test]
fn a_truncated_answer_whose_tcp_server_falls_silent_ends_at_the_one_deadline() {
    // A listener that never accepts: the kernel takes the connection into
    // its queue and the query into the connection, and nothing is written
    // back, for as long as the test holds the listener.
    let (socket, listener) = both();
    let server = over_udp(socket, vec![Reply::TruncatedWhole]);
    let (asked, took) =
        atomos_testkit::own_time::own_time(|| ask(server, &query(33), Instant::now() + SHORT));
    match asked {
        Err(Unanswered::Unreached(error)) => assert_eq!(error.kind(), ErrorKind::TimedOut),
        other => panic!("{other:?}"),
    }
    assert!(took < SHORT * 2, "it waited {took:?}");
    // It was asked again over TCP: the connection waits on the listener.
    assert!(atomos_testkit_bus::peers::waiting(&listener));
}

/// An answer that comes after the deadline is no answer: the exchange has
/// ended, saying the deadline passed. Technique: boundary value, the reply
/// sent only once the deadline has passed. Oracle: the crate's contract
/// (no answer by the deadline is `TimedOut`).
#[test]
fn an_answer_sent_after_the_deadline_is_none() {
    let socket = datagram_socket();
    let server = socket.local_addr().expect("its address");
    let (late, waiting) = std::sync::mpsc::channel::<()>();
    let answering = std::thread::spawn(move || {
        let mut asked = vec![0_u8; 512];
        let (length, peer) = socket.recv_from(&mut asked).expect("a query");
        // Answered only once the client has stopped waiting.
        waiting.recv().expect("the deadline passed");
        let _ = socket.send_to(&Reply::Answer.to(&asked[..length]), peer);
    });
    let (asked, took) =
        atomos_testkit::own_time::own_time(|| ask(server, &query(35), Instant::now() + SHORT));
    late.send(()).expect("the server waits");
    answering.join().expect("answered late");
    match asked {
        Err(Unanswered::Unreached(error)) => assert_eq!(error.kind(), ErrorKind::TimedOut),
        other => panic!("{other:?}"),
    }
    assert!(took < SHORT * 2, "it waited {took:?}");
}

/// A refusal that echoes no question is read by its whole response code:
/// BADVERS, whose header says NOERROR and whose OPT says the rest (RFC
/// 6891 sections 6.1.3 and 7), is the answer; the same header with no OPT
/// is no refusal, and answers no question asked. Technique: decision
/// table, the header's code against the OPT's upper bits. Oracle: RFC 6891
/// section 6.1.3.
#[test]
fn a_refusal_is_read_by_its_whole_response_code() {
    let asked = query(37);
    let reply = |extended: Option<u8>| {
        let mut reply = Message::reply_to(&message::read(&asked).expect("a query"));
        reply.questions.clear();
        if let Some(extended_rcode) = extended {
            let edns = Edns {
                payload: 1232,
                extended_rcode,
                version: 0,
                dnssec_ok: false,
                attributes: Vec::new(),
            };
            reply.additionals.push(edns.record().expect("an OPT"));
        }
        let mut framed = Vec::new();
        atomos_dns::tcp::write(&mut framed, &reply.bytes().expect("an answer")).expect("framed");
        Stream {
            written: Vec::new(),
            read: Cursor::new(framed),
        }
    };
    let answer = ask_on(&mut reply(Some(1)), &asked).expect("BADVERS is the answer");
    let edns = Edns::of(&answer.message).expect("an OPT").expect("one");
    assert_eq!(edns.rcode(answer.message.flags), RCODE_BADVERS);
    assert!(matches!(
        ask_on(&mut reply(None), &asked),
        Err(Unanswered::Unasked)
    ));
}
