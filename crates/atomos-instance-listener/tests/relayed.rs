// SPDX-License-Identifier: Apache-2.0

//! One connection's exchange against decision 0374: the instance's
//! requests reach the issuer as Varlink calls naming the context ID the
//! listener was given, its replies come back as the channel's answers, the
//! exchange ends where the issuer's last answer, the instance's close, the
//! bound of requests or the deadline says -- and bytes that are no frame of
//! the channel, and replies that are no answer of it, reach neither side.

mod common;

use std::io::{BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::thread;
use std::time::Instant;

use atomos_instance_channel::issuer::{LONGEST, Unanswered};
use atomos_instance_channel::{
    Answer, Challenge, Direction, Error, HEADER, Header, Issued, Kind, Octets, Proof, Reason,
    Refusal, Request,
};
use atomos_instance_listener::relay::{Ended, Fault, REQUESTS, relayed};
use atomos_testkit::timeout::Timeout;
use atomos_varlink::client::Client;
use atomos_varlink::connection;

use common::{Asked, asked, called, enrolment, enrolment_asked, sent};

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
fn refused(reason: &str) -> Vec<u8> {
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

/// The listener's end of a connection to an issuer, and the issuer's.
fn issuer_pair() -> (Client, UnixStream) {
    let (listener_end, issuer_end) = UnixStream::pair().expect("a pair");
    (Client::over(listener_end, LONGEST), issuer_end)
}

/// A deadline no exchange of these tests comes near.
fn deadline() -> Instant {
    Instant::now() + Timeout::Answer.duration()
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
    let (mut instance, mut instance_end) = UnixStream::pair().expect("a pair");
    let (mut client, issuer_end) = issuer_pair();
    let issuing = issuer(issuer_end, vec![challenge_reply(), issued_reply()]);
    let instance_side = thread::spawn(move || {
        instance.write_all(&enrolment().encoded()).expect("sent");
        let first = Answer::read(&frame(&mut instance, Direction::Answer)).expect("an answer");
        instance.write_all(&proof().encoded()).expect("sent");
        let second = Answer::read(&frame(&mut instance, Direction::Answer)).expect("an answer");
        (first, second)
    });
    let ended =
        relayed(&mut instance_end, 2_145_716_117, &mut client, deadline()).expect("relayed");
    assert_eq!(ended, Ended::Answered);
    drop(client);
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
    let (mut instance, mut instance_end) = UnixStream::pair().expect("a pair");
    let (mut client, issuer_end) = issuer_pair();
    let issuing = issuer(issuer_end, vec![refused("unknown_instance")]);
    instance.write_all(&enrolment().encoded()).expect("sent");
    instance.write_all(&proof().encoded()).expect("sent");
    assert_eq!(
        relayed(&mut instance_end, 3, &mut client, deadline()).expect("relayed"),
        Ended::Answered
    );
    assert_eq!(
        Answer::read(&frame(&mut instance, Direction::Answer)),
        Ok(Answer::Refusal(Refusal {
            reason: Reason::UnknownInstance,
        }))
    );
    drop(client);
    assert_eq!(issuing.join().expect("the issuer").len(), 1);
    // The instance closes after the challenge: closed, the issuer asked
    // once.
    let (mut instance, mut instance_end) = UnixStream::pair().expect("a pair");
    let (mut client, issuer_end) = issuer_pair();
    let issuing = issuer(issuer_end, vec![challenge_reply()]);
    instance.write_all(&enrolment().encoded()).expect("sent");
    instance.shutdown(std::net::Shutdown::Write).expect("shut");
    assert_eq!(
        relayed(&mut instance_end, 3, &mut client, deadline()).expect("relayed"),
        Ended::Closed
    );
    drop(client);
    assert_eq!(issuing.join().expect("the issuer").len(), 1);
    // An issuer that challenges every request: the connection ends after
    // its last.
    let (mut instance, mut instance_end) = UnixStream::pair().expect("a pair");
    let (mut client, issuer_end) = issuer_pair();
    let issuing = issuer(issuer_end, vec![challenge_reply(); REQUESTS]);
    for _ in 0..REQUESTS {
        instance.write_all(&enrolment().encoded()).expect("sent");
    }
    instance
        .write_all(&enrolment().encoded())
        .expect("one more, never read");
    assert_eq!(
        relayed(&mut instance_end, 3, &mut client, deadline()).expect("relayed"),
        Ended::Exhausted
    );
    drop(client);
    assert_eq!(issuing.join().expect("the issuer").len(), REQUESTS);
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
        let (mut instance, mut instance_end) = UnixStream::pair().expect("a pair");
        let (mut client, mut issuer_end) = issuer_pair();
        instance.write_all(&sent).expect("sent");
        instance.shutdown(std::net::Shutdown::Write).expect("shut");
        let fault = relayed(&mut instance_end, 3, &mut client, deadline()).expect_err("refused");
        match (fault, refused) {
            (Fault::Request(error), Some(refused)) => assert_eq!(error, refused),
            // A body cut short is the stream's end before the frame's.
            (Fault::Instance(error), None) => {
                assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
            }
            (other, refused) => panic!("{other:?} for {refused:?}"),
        }
        drop(client);
        let mut heard = Vec::new();
        issuer_end.read_to_end(&mut heard).expect("read");
        assert_eq!(heard, Vec::<u8>::new(), "the issuer heard something");
    }
}

/// Verifies: REQ-IDENTITY-310. Technique: partition. Oracle: specification.
/// A reply that is no answer of the channel -- a challenge of no
/// parameters, an error that is no refusal, bytes that are no Varlink --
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
        (refused("no_such_reason"), "Reason"),
        (sent("no message of Varlink"), "Message"),
        (Vec::new(), "Ended"),
    ] {
        let (mut instance, mut instance_end) = UnixStream::pair().expect("a pair");
        let (mut client, mut issuer_end) = issuer_pair();
        let issuing = thread::spawn(move || {
            let mut reading = BufReader::new(issuer_end.try_clone().expect("a second"));
            let call = called(&mut reading).expect("a call");
            issuer_end.write_all(&reply).expect("answered");
            call
        });
        instance.write_all(&enrolment().encoded()).expect("sent");
        let fault = relayed(&mut instance_end, 3, &mut client, deadline()).expect_err("refused");
        let kind = match fault {
            Fault::Answer(Unanswered::Failed { .. }) => "Failed",
            Fault::Answer(Unanswered::Reason { .. }) => "Reason",
            Fault::Answer(_) => "Answer",
            Fault::Issuer(connection::Error::Message(_)) => "Message",
            Fault::Issuer(connection::Error::Ended) => "Ended",
            other => panic!("{other:?}"),
        };
        assert_eq!(kind, expected);
        assert_eq!(
            asked(&issuing.join().expect("the issuer")),
            enrolment_asked(3)
        );
        drop((instance_end, client));
        let mut heard = Vec::new();
        instance.read_to_end(&mut heard).expect("read");
        assert_eq!(heard, Vec::<u8>::new(), "the instance heard something");
    }
}

/// Verifies: REQ-IDENTITY-310. Technique: boundary. Oracle: specification.
/// An issuer that does not answer by the exchange's deadline ends the
/// exchange: the call is waited for no longer than what is left of it.
#[test]
fn an_issuer_that_answers_after_the_deadline_ends_the_exchange() {
    let (mut instance, mut instance_end) = UnixStream::pair().expect("a pair");
    let (mut client, issuer_end) = issuer_pair();
    instance.write_all(&enrolment().encoded()).expect("sent");
    // The deadline has passed once the request is read: the call is sent,
    // and its reply not waited for.
    let fault = relayed(&mut instance_end, 3, &mut client, Instant::now()).expect_err("ended");
    assert!(
        matches!(fault, Fault::Issuer(connection::Error::TimedOut(_))),
        "{fault:?}"
    );
    drop(client);
    let mut reading = BufReader::new(issuer_end);
    assert_eq!(
        asked(&called(&mut reading).expect("the call, sent")),
        enrolment_asked(3)
    );
}
