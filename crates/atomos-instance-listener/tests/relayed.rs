// SPDX-License-Identifier: Apache-2.0

//! One connection's exchange against decision 0374: the instance's
//! requests reach the issuer as Varlink calls naming the context ID the
//! listener was given, its replies come back as the channel's answers, the
//! exchange ends where the issuer's last answer, the instance's close or
//! the bound of requests says -- and bytes that are no frame of the
//! channel, and replies that are no answer of it, reach neither side. No
//! step waits: each says what it awaits, and goes on once that came.

mod common;

use std::io::{BufReader, ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::thread;

use atomos_instance_channel::issuer::{LONGEST, Unanswered};
use atomos_instance_channel::{
    Answer, Challenge, Direction, Error, HEADER, Header, Issued, Kind, Octets, Proof, Reason,
    Refusal, Request,
};
use atomos_instance_listener::relay::{self, Awaits, Ended, Fault, Party, REQUESTS, Relay, Turn};
use atomos_syscall::event::{self, PollFd, PollFlags};
use atomos_syscall::time::Timespec;
use atomos_testkit::timeout::Timeout;
use atomos_varlink::connection::{self, Connection, Descriptors};

use common::{Asked, asked, called, enrolment, enrolment_asked, filled, sent};

/// A proof.
fn proof() -> Request {
    let field = |fill| Octets::new(vec![fill; 8]).expect("short");
    Request::Proof(Proof {
        credential_secret: Octets::new(vec![0x5e; 32]).expect("short"),
        instance_key: field(1),
        certification: field(2),
        certification_signature: field(3),
        quote: field(4),
        quote_signature: field(5),
    })
}

/// A challenge.
fn challenge() -> Answer {
    Answer::Challenge(Challenge {
        credential: Octets::new(vec![0xc1; 3]).expect("short"),
        encrypted_secret: Octets::new(vec![0xe5; 3]).expect("short"),
        certification_nonce: [7; 32],
        quote_nonce: [9; 32],
    })
}

/// The issuer's reply that is [`challenge`], its base64 worked out by hand.
fn challenge_reply() -> Vec<u8> {
    sent(&format!(
        r#"{{"parameters":{{"credential":"wcHB","encrypted_secret":"5eXl","certification_nonce":"{}","quote_nonce":"{}"}}}}"#,
        "BwcH".repeat(10) + "Bwc=",
        "CQkJ".repeat(10) + "CQk="
    ))
}

/// The certificates.
fn issued() -> Answer {
    Answer::Issued(Issued::new(vec![Octets::new(vec![0x30; 3]).expect("short")]).expect("one"))
}

/// The issuer's reply that is [`issued`].
fn issued_reply() -> Vec<u8> {
    sent(r#"{"parameters":{"certificates":["MDAw"]}}"#)
}

/// The issuer's refusal for `reason`, by its word.
fn refusal_reply(reason: &str) -> Vec<u8> {
    sent(&format!(
        r#"{{"error":"de.ts13.atomos.InstanceIssuer.Refused","parameters":{{"reason":"{reason}"}}}}"#
    ))
}

/// One whole frame read from `stream`, travelling `way`.
fn frame(stream: &mut impl Read, way: Direction) -> Vec<u8> {
    let mut header = [0; HEADER];
    stream.read_exact(&mut header).expect("a header");
    let length = Header::read(header, way)
        .expect("a header of the channel")
        .length;
    let mut whole = header.to_vec();
    whole.resize(HEADER + length, 0);
    stream.read_exact(&mut whole[HEADER..]).expect("a body");
    whole
}

/// The listener's end of a connection to an issuer, as the program makes
/// it, and the issuer's.
fn issuer_pair() -> (Connection, UnixStream) {
    let (listener_end, issuer_end) = UnixStream::pair().expect("a pair");
    (
        Connection::new(listener_end, LONGEST, Descriptors::Refused),
        issuer_end,
    )
}

/// The exchange of the instance `cid` over `instance` -- the listener's
/// end of the instance's connection -- and `asking`, run to its end, each
/// wait for what it awaits bounded as an answer's.
fn relayed(instance: &UnixStream, cid: u32, mut asking: Connection) -> Result<Ended, Fault> {
    let mut relay = Relay::new(cid);
    loop {
        let awaits = match relay.advanced(instance, &mut asking)? {
            Turn::Waits(awaits) => awaits,
            Turn::Ended(ended) => return Ok(ended),
        };
        let events = if awaits.writable() {
            PollFlags::OUT
        } else {
            PollFlags::IN
        };
        let mut waited = match awaits.party() {
            Party::Instance => [PollFd::new(instance, events)],
            Party::Issuer => [PollFd::new(&asking, events)],
        };
        let ready = event::poll(
            &mut waited,
            Some(&Timespec::from(Timeout::Answer.duration())),
        );
        assert_eq!(ready, Ok(1), "{awaits:?} did not come");
    }
}

/// An issuer that answers each call it reads with the next of `replies`,
/// and hands back what each asked once its listener closes or the replies
/// run out.
fn issuer(stream: UnixStream, replies: Vec<Vec<u8>>) -> thread::JoinHandle<Vec<Asked>> {
    thread::spawn(move || {
        let mut reading = BufReader::new(stream.try_clone().expect("a second descriptor"));
        let mut writing = stream;
        let mut heard = Vec::new();
        for reply in replies {
            let Some(call) = called(&mut reading) else {
                break;
            };
            heard.push(asked(&call));
            writing.write_all(&reply).expect("answered");
        }
        heard
    })
}

/// Verifies: REQ-IDENTITY-310. Technique: scenario. Oracle: specification.
#[test]
fn an_enrolment_and_its_proof_reach_the_issuer_as_the_instance_s_and_its_answers_come_back() {
    let (mut instance, instance_end) = UnixStream::pair().expect("a pair");
    let (asking, issuer_end) = issuer_pair();
    let issuing = issuer(issuer_end, vec![challenge_reply(), issued_reply()]);
    let instance_side = thread::spawn(move || {
        instance.write_all(&enrolment().encoded()).expect("sent");
        let first = Answer::read(&frame(&mut instance, Direction::Answer)).expect("an answer");
        instance.write_all(&proof().encoded()).expect("sent");
        let second = Answer::read(&frame(&mut instance, Direction::Answer)).expect("an answer");
        (first, second)
    });
    let ended = relayed(&instance_end, 2_145_716_117, asking).expect("relayed");
    assert_eq!(ended, Ended::Answered);
    assert_eq!(
        instance_side.join().expect("the instance"),
        (challenge(), issued())
    );
    let heard = issuing.join().expect("the issuer");
    assert_eq!(heard.len(), 2);
    assert_eq!(heard[0], enrolment_asked(2_145_716_117));
    let (method, cid, fields) = &heard[1];
    assert_eq!(method, "de.ts13.atomos.InstanceIssuer.Prove");
    assert_eq!(cid.as_deref(), Some("2145716117"));
    let names: Vec<&str> = fields.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        names,
        [
            "certification",
            "certification_signature",
            "credential_secret",
            "instance_key",
            "quote",
            "quote_signature"
        ]
    );
    assert!(fields.contains(&("quote".to_owned(), "BAQEBAQEBAQ=".to_owned())));
}

/// Verifies: REQ-IDENTITY-310. Technique: state-transition. Oracle: specification.
#[test]
fn a_refusal_ends_the_exchange_a_close_ends_it_and_a_challenge_after_the_last_request_ends_it() {
    // A refusal at the first request: answered, the second never read.
    let (mut instance, instance_end) = UnixStream::pair().expect("a pair");
    let (asking, issuer_end) = issuer_pair();
    let issuing = issuer(issuer_end, vec![refusal_reply("unknown_instance")]);
    instance.write_all(&enrolment().encoded()).expect("sent");
    instance.write_all(&proof().encoded()).expect("sent");
    assert_eq!(
        relayed(&instance_end, 3, asking).expect("relayed"),
        Ended::Answered
    );
    assert_eq!(
        Answer::read(&frame(&mut instance, Direction::Answer)),
        Ok(Answer::Refusal(Refusal {
            reason: Reason::UnknownInstance,
        }))
    );
    assert_eq!(issuing.join().expect("the issuer").len(), 1);
    // The instance closes after the challenge: closed, the issuer asked
    // once.
    let (mut instance, instance_end) = UnixStream::pair().expect("a pair");
    let (asking, issuer_end) = issuer_pair();
    let issuing = issuer(issuer_end, vec![challenge_reply()]);
    instance.write_all(&enrolment().encoded()).expect("sent");
    instance.shutdown(std::net::Shutdown::Write).expect("shut");
    assert_eq!(
        relayed(&instance_end, 3, asking).expect("relayed"),
        Ended::Closed
    );
    assert_eq!(issuing.join().expect("the issuer").len(), 1);
    // An issuer that challenges every request: the connection ends after
    // its last, and what the instance sends past it is never read.
    let (mut instance, instance_end) = UnixStream::pair().expect("a pair");
    let (asking, issuer_end) = issuer_pair();
    let issuing = issuer(issuer_end, vec![challenge_reply(); REQUESTS]);
    for _ in 0..REQUESTS {
        instance.write_all(&enrolment().encoded()).expect("sent");
    }
    let past = enrolment().encoded();
    instance.write_all(&past).expect("one more, never read");
    assert_eq!(
        relayed(&instance_end, 3, asking).expect("relayed"),
        Ended::Exhausted
    );
    assert_eq!(issuing.join().expect("the issuer").len(), REQUESTS);
    instance_end
        .set_nonblocking(true)
        .expect("read without waiting");
    let mut left = vec![0; past.len() + 1];
    assert_eq!(
        (&instance_end).read(&mut left).expect("still there"),
        past.len()
    );
}

/// Verifies: REQ-IDENTITY-310. Technique: state-transition. Oracle: specification.
///
/// Each step goes as far as what came lets it, and says what it awaits: a
/// request is waited for until its header and then its body came whole,
/// the call is sent as soon as the request is, the reply waited for until
/// it came whole, and the answer sent at once; a challenge then awaits the
/// next request.
#[test]
fn each_step_goes_as_far_as_what_came_and_says_what_it_awaits() {
    let (mut instance, instance_end) = UnixStream::pair().expect("a pair");
    let (mut asking, mut issuer_end) = issuer_pair();
    let mut relay = Relay::new(3);
    let mut step = |asking: &mut Connection| relay.advanced(&instance_end, asking);
    assert_eq!(step(&mut asking).ok(), Some(Turn::Waits(Awaits::Request)));
    let request = enrolment().encoded();
    let (header, body) = request.split_at(HEADER);
    instance.write_all(&header[..2]).expect("sent");
    assert_eq!(step(&mut asking).ok(), Some(Turn::Waits(Awaits::Request)));
    instance.write_all(&header[2..]).expect("sent");
    assert_eq!(step(&mut asking).ok(), Some(Turn::Waits(Awaits::Request)));
    instance.write_all(body).expect("sent");
    // The call fits the socket: it is sent, and the reply awaited.
    assert_eq!(step(&mut asking).ok(), Some(Turn::Waits(Awaits::Reply)));
    let mut reading = BufReader::new(issuer_end.try_clone().expect("a second descriptor"));
    assert_eq!(
        asked(&called(&mut reading).expect("the call")),
        enrolment_asked(3)
    );
    let reply = challenge_reply();
    let (first, rest) = reply.split_at(reply.len() / 2);
    issuer_end.write_all(first).expect("half the reply");
    assert_eq!(step(&mut asking).ok(), Some(Turn::Waits(Awaits::Reply)));
    issuer_end.write_all(rest).expect("the rest");
    // The answer fits the socket: sent, and the next request awaited.
    assert_eq!(step(&mut asking).ok(), Some(Turn::Waits(Awaits::Request)));
    assert_eq!(
        Answer::read(&frame(&mut instance, Direction::Answer)),
        Ok(challenge())
    );
    for (awaits, party, writable) in [
        (Awaits::Request, Party::Instance, false),
        (Awaits::Call, Party::Issuer, true),
        (Awaits::Reply, Party::Issuer, false),
        (Awaits::Answer, Party::Instance, true),
    ] {
        assert_eq!((awaits.party(), awaits.writable()), (party, writable));
    }
}

/// Verifies: REQ-IDENTITY-310. Technique: boundary. Oracle: specification.
///
/// A side that takes nothing is waited for: a call the issuer's socket has
/// no room for awaits room, sent once the issuer reads, and an answer the
/// instance's socket has no room for awaits room too, sent once the
/// instance reads -- neither by a wait of the step's own.
#[test]
fn a_side_that_takes_nothing_is_awaited_for_room_and_sent_to_once_it_reads() {
    let (mut instance, instance_end) = UnixStream::pair().expect("a pair");
    let (listener_end, mut issuer_end) = UnixStream::pair().expect("a pair");
    let call_room = filled(&listener_end);
    let mut asking = Connection::new(listener_end, LONGEST, Descriptors::Refused);
    let mut relay = Relay::new(3);
    instance.write_all(&enrolment().encoded()).expect("sent");
    assert_eq!(
        relay.advanced(&instance_end, &mut asking).ok(),
        Some(Turn::Waits(Awaits::Call))
    );
    // The issuer reads what filled its socket: the call is sent at the
    // next step, and the reply awaited.
    let mut reading = BufReader::new(issuer_end.try_clone().expect("a second descriptor"));
    let mut room = vec![0; call_room];
    reading.read_exact(&mut room).expect("what filled it");
    assert_eq!(
        relay.advanced(&instance_end, &mut asking).ok(),
        Some(Turn::Waits(Awaits::Reply))
    );
    let call = called(&mut reading).expect("the call");
    assert_eq!(asked(&call), enrolment_asked(3));
    // The instance's socket full, the answer awaits room.
    let answer_room = filled(&instance_end);
    issuer_end
        .write_all(&refusal_reply("unknown_instance"))
        .expect("answered");
    assert_eq!(
        relay.advanced(&instance_end, &mut asking).ok(),
        Some(Turn::Waits(Awaits::Answer))
    );
    let mut room = vec![0; answer_room];
    instance.read_exact(&mut room).expect("what filled it");
    assert_eq!(
        relay.advanced(&instance_end, &mut asking).ok(),
        Some(Turn::Ended(Ended::Answered))
    );
    assert_eq!(
        Answer::read(&frame(&mut instance, Direction::Answer)),
        Ok(Answer::Refusal(Refusal {
            reason: Reason::UnknownInstance,
        }))
    );
}

/// Verifies: REQ-IDENTITY-310. Technique: fault-injection. Oracle:
/// specification (unix(7): a write to a closed peer is `EPIPE`, a read
/// from a peer that closed with bytes of ours unread `ECONNRESET`).
///
/// An instance that hangs up before its answer is sent, or that leaves
/// its answer unread and closes, ends its exchange as its connection's
/// failure -- with no signal (`MSG_NOSIGNAL`).
#[test]
fn an_instance_that_hangs_up_ends_its_exchange_as_its_connection_s_failure() {
    let (mut instance, instance_end) = UnixStream::pair().expect("a pair");
    let (asking, issuer_end) = issuer_pair();
    let issuing = issuer(issuer_end, vec![refusal_reply("unknown_instance")]);
    instance.write_all(&enrolment().encoded()).expect("sent");
    drop(instance);
    let fault = relayed(&instance_end, 3, asking).expect_err("its end");
    assert!(
        matches!(&fault, Fault::Instance(error) if error.kind() == ErrorKind::BrokenPipe),
        "{fault:?}"
    );
    assert_eq!(issuing.join().expect("the issuer").len(), 1);
    // A challenge left unread, and the connection closed.
    let (mut instance, instance_end) = UnixStream::pair().expect("a pair");
    let (asking, issuer_end) = issuer_pair();
    let issuing = issuer(issuer_end, vec![challenge_reply()]);
    instance.write_all(&enrolment().encoded()).expect("sent");
    let closing = thread::spawn(move || {
        // The answer has come once its first byte is readable, and is left
        // unread.
        let mut waited = [PollFd::new(&instance, PollFlags::IN)];
        let ready = event::poll(
            &mut waited,
            Some(&Timespec::from(Timeout::Answer.duration())),
        );
        assert_eq!(ready, Ok(1));
        drop(instance);
    });
    let fault = relayed(&instance_end, 3, asking).expect_err("its end");
    closing.join().expect("closed");
    assert!(
        matches!(&fault, Fault::Instance(error) if error.kind() == ErrorKind::ConnectionReset),
        "{fault:?}"
    );
    assert_eq!(issuing.join().expect("the issuer").len(), 1);
}

/// Verifies: REQ-IDENTITY-310. Technique: partition. Oracle: specification.
#[test]
fn bytes_that_are_no_request_never_reach_the_issuer() {
    let mut wrong_kind = challenge().encoded();
    let mut cut_body = enrolment().encoded();
    cut_body.truncate(cut_body.len() - 1);
    let mut body_refused = enrolment().encoded();
    // The attestation key's length, the second field's, said as nought.
    let at = HEADER + 2 + 40;
    body_refused[at..at + 2].copy_from_slice(&[0, 0]);
    for (sent, refused) in [
        (b"SSH-2.0-OpenSSH_10.0\r\n".to_vec(), Some(Error::Magic)),
        (
            std::mem::take(&mut wrong_kind),
            Some(Error::Direction {
                kind: Kind::Challenge,
                way: Direction::Request,
            }),
        ),
        (
            body_refused,
            Some(Error::Field {
                field: "attestation key",
                length: 0,
                longest: atomos_instance_channel::TPM_STRUCTURE,
            }),
        ),
        (cut_body, None),
        (b"atomo".to_vec(), None),
    ] {
        let (mut instance, instance_end) = UnixStream::pair().expect("a pair");
        let (asking, mut issuer_end) = issuer_pair();
        instance.write_all(&sent).expect("sent");
        instance.shutdown(std::net::Shutdown::Write).expect("shut");
        let fault = relayed(&instance_end, 3, asking).expect_err("refused");
        match (fault, refused) {
            (Fault::Request(error), Some(refused)) => assert_eq!(error, refused),
            // A frame cut short is the stream's end before the frame's.
            (Fault::Instance(error), None) => {
                assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
            }
            (other, refused) => panic!("{other:?} for {refused:?}"),
        }
        let mut heard = Vec::new();
        issuer_end.read_to_end(&mut heard).expect("read");
        assert_eq!(heard, Vec::<u8>::new(), "the issuer heard something");
    }
}

/// A stream whose every read fails as no other: a connection the kernel
/// broke.
struct Broken;

impl Read for Broken {
    fn read(&mut self, _room: &mut [u8]) -> Result<usize, std::io::Error> {
        Err(ErrorKind::ConnectionReset.into())
    }
}

/// Verifies: REQ-IDENTITY-310. Technique: partition. Oracle: specification.
///
/// A request read off a stream that is all the instance sent, as its raw
/// fuzz target reads it (`receive_instance_stream`): each request whole
/// and no byte past it, none at the stream's end; a frame cut short, a
/// stream that would wait and one that fails are the stream's fault, and
/// a header of no request the request's, its body never read.
#[test]
fn a_request_is_read_whole_off_a_stream_and_no_byte_past_it() {
    let mut both = enrolment().encoded();
    both.extend(proof().encoded());
    let mut stream = both.as_slice();
    assert_eq!(
        relay::request(&mut stream).expect("read"),
        Some(enrolment())
    );
    assert_eq!(stream, proof().encoded().as_slice());
    assert_eq!(relay::request(&mut stream).expect("read"), Some(proof()));
    assert_eq!(relay::request(&mut stream).expect("read"), None);
    let cut = enrolment().encoded();
    let fault = relay::request(&mut cut.get(..cut.len() - 1).expect("cut")).expect_err("cut");
    assert!(
        matches!(&fault, Fault::Instance(error) if error.kind() == ErrorKind::UnexpectedEof),
        "{fault:?}"
    );
    let challenged = challenge().encoded();
    let mut wrong = challenged.as_slice();
    let fault = relay::request(&mut wrong).expect_err("no request");
    assert!(
        matches!(
            &fault,
            Fault::Request(Error::Direction {
                kind: Kind::Challenge,
                way: Direction::Request,
            })
        ),
        "{fault:?}"
    );
    assert_eq!(
        wrong.len(),
        challenged.len() - HEADER,
        "the body never read"
    );
    let (_instance, waiting) = UnixStream::pair().expect("a pair");
    waiting.set_nonblocking(true).expect("made not to wait");
    let fault = relay::request(&mut &waiting).expect_err("nothing came");
    assert!(
        matches!(&fault, Fault::Instance(error) if error.kind() == ErrorKind::WouldBlock),
        "{fault:?}"
    );
    let fault = relay::request(&mut Broken).expect_err("broken");
    assert!(
        matches!(&fault, Fault::Instance(error) if error.kind() == ErrorKind::ConnectionReset),
        "{fault:?}"
    );
}

/// Verifies: REQ-IDENTITY-310. Technique: partition. Oracle: specification.
/// A reply that is no answer of the channel -- a challenge of no
/// parameters, an error that is no refusal, bytes that are no Varlink, a
/// call where a reply is awaited, a reply past the connection's bound --
/// and an issuer that closes: the exchange ends, and the instance hears
/// nothing.
#[test]
fn an_issuer_that_answers_no_answer_or_closes_ends_the_exchange_and_the_instance_hears_nothing() {
    for (reply, expected) in [
        (sent(r#"{"parameters":{}}"#), "Answer"),
        (
            sent(r#"{"error":"org.varlink.service.MethodNotFound","parameters":{}}"#),
            "Failed",
        ),
        (refusal_reply("no_such_reason"), "Reason"),
        (sent("no message of Varlink"), "Message"),
        (
            sent(r#"{"method":"de.ts13.atomos.InstanceIssuer.Enrol","parameters":{}}"#),
            "Call",
        ),
        (vec![b' '; LONGEST + 2], "Framing"),
        (Vec::new(), "Ended"),
    ] {
        let (mut instance, instance_end) = UnixStream::pair().expect("a pair");
        let (asking, mut issuer_end) = issuer_pair();
        let issuing = thread::spawn(move || {
            let mut reading = BufReader::new(issuer_end.try_clone().expect("a second"));
            let call = called(&mut reading).expect("a call");
            issuer_end.write_all(&reply).expect("answered");
            call
        });
        instance.write_all(&enrolment().encoded()).expect("sent");
        let fault = relayed(&instance_end, 3, asking).expect_err("refused");
        let kind = match fault {
            Fault::Answer(Unanswered::Failed { .. }) => "Failed",
            Fault::Answer(Unanswered::Reason { .. }) => "Reason",
            Fault::Answer(_) => "Answer",
            Fault::Issuer(connection::Error::Message(_)) => "Message",
            Fault::Issuer(connection::Error::Unexpected("call")) => "Call",
            Fault::Issuer(connection::Error::Framing(_)) => "Framing",
            Fault::Issuer(connection::Error::Ended) => "Ended",
            other => panic!("{other:?}"),
        };
        assert_eq!(kind, expected);
        assert_eq!(
            asked(&issuing.join().expect("the issuer")),
            enrolment_asked(3)
        );
        drop(instance_end);
        let mut heard = Vec::new();
        instance.read_to_end(&mut heard).expect("read");
        assert_eq!(heard, Vec::<u8>::new(), "the instance heard something");
    }
}

/// Verifies: REQ-IDENTITY-310. Technique: partition. Oracle: specification.
/// Each way an exchange ends early is said with whom it waited for.
#[test]
fn each_early_end_says_whom_it_concerns() {
    for (fault, line) in [
        (
            Fault::Late(Party::Instance),
            "its deadline passed while it waited for the instance",
        ),
        (
            Fault::Late(Party::Issuer),
            "its deadline passed while it waited for the issuer",
        ),
        (
            Fault::HungUp(Party::Issuer),
            "the issuer hung up before its turn",
        ),
        (
            Fault::Unwatched(atomos_event_loop::Error::Ended),
            "the loop could not wait on its connections",
        ),
    ] {
        assert!(atomos_error::said(&fault).starts_with(line), "{fault:?}");
    }
}
