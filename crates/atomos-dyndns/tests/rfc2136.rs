// SPDX-License-Identifier: Apache-2.0

//! The signed update (RFC 2136, RFC 8945) held to BIND's `nsupdate`, which
//! is what an operator keeps a zone with by hand (§7): an update this crate
//! signs carries the MAC nsupdate's would, says what nsupdate's says, and an
//! answer nsupdate believes is one this crate believes -- and one it does
//! not, for each way an answer can be wrong.
//!
//! The server here answers on the loopback, one connection at a time, over
//! TLS (RFC 7858) under a certificate of its own for `localhost`, which the
//! client is told to trust alone. Its signing of an answer is the test's
//! own, and is held to nsupdate first: nsupdate exits with success only for
//! an answer it believes.

use std::io::{Read, Write as _};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::process::Stdio;
use std::thread::JoinHandle;

use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_cryptography::tls::{self, Client, Uninterrupted};
use atomos_dns::message::{
    self, CLASS_ANY, CLASS_IN, Data, Flag, Message, RCODE_NXDOMAIN, Record, TYPE_SOA, TYPE_TSIG,
};
use atomos_dns::name::Name;
use atomos_dns::tcp;
use atomos_dns::tsig::hmac_sha256;
use atomos_dyndns::tsig::{self, FUDGE, Key, Unbelieved};
use atomos_dyndns::update::{self, Error, Server};
use atomos_testkit::timeout::Timeout;

const KEY_NAME: &str = "office-update.example.net";
const SECRET: &[u8; 32] = b"0123456789abcdef0123456789abcdef";
const ZONE: &str = "example.com";
const DOMAIN: &str = "office.example.com";
const ADDRESS: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
/// The name the server is asked by, and its certificate names.
const HOST: &str = "localhost";

fn key() -> Key {
    Key::new(KEY_NAME, &atomos_secret::bytes(SECRET)).expect("a key")
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs()
}

/// A server on the loopback, by [`HOST`], that takes one connection, holds
/// the TLS of it, reads one message, writes what `answer` makes of it, and
/// hands back the message; and its certificate, the one root a client of it
/// is to trust.
fn serve_dns(
    answer: impl FnOnce(&[u8]) -> Vec<u8> + Send + 'static,
) -> (Server, String, JoinHandle<Vec<u8>>) {
    let tls = tls::Server::self_certified(HOST).expect("a server's certificate");
    let certificate = tls.certificate().to_owned();
    let (port, handle) = serving(tls, answer);
    let server = Server {
        host: HOST.to_owned(),
        port,
    };
    (server, certificate, handle)
}

/// [`serve_dns`]'s server under `tls`, on a port of the loopback: the port,
/// and what hands back the message it read.
fn serving(
    tls: tls::Server,
    answer: impl FnOnce(&[u8]) -> Vec<u8> + Send + 'static,
) -> (u16, JoinHandle<Vec<u8>>) {
    let (port, accepted) = accepting();
    let handle = std::thread::spawn(move || {
        let mut stream = tls
            .accept(Uninterrupted::new(
                accepted.join().expect("accepted"),
                Timeout::Answer.duration(),
            ))
            .expect("the client's TLS");
        let request = tcp::read(&mut stream)
            .expect("a message")
            .expect("one before the end");
        tcp::write(&mut stream, &answer(&request)).expect("answered");
        // Until the client has read it and gone.
        let mut rest = Vec::new();
        let _ = stream.read_to_end(&mut rest);
        request
    });
    (port, handle)
}

/// A port on the loopback, and the one connection it takes.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn accepting() -> (u16, JoinHandle<TcpStream>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
    let port = listener.local_addr().expect("its address").port();
    let handle = std::thread::spawn(move || {
        // Accepted once a connection waits on the listener: its readiness,
        // within the bound, an event of the kernel's.
        assert!(
            atomos_testkit::peers::readable(&listener, Timeout::Answer),
            "nobody connected"
        );
        let (stream, _) = listener
            .accept()
            .unwrap_or_else(|error| panic!("accepting: {}", atomos_error::said(&error)));
        stream.set_nonblocking(false).expect("blocking");
        stream
    });
    (port, handle)
}

/// A client that trusts `certificate` alone, judging nothing by
/// revocation: the primary is the test's own.
fn client(certificate: &str) -> Client {
    Client::trusting_only(
        certificate.as_bytes(),
        atomos_cryptography::tls::revocation::Authority::Project,
        Checked::Not(Unchecked::TestAuthority),
    )
    .expect("a client")
}

/// A message's TSIG record, read: when it was signed, its MAC, and the
/// message as it was before it was signed.
struct Signature {
    time: u64,
    mac: Vec<u8>,
    unsigned: Vec<u8>,
}

fn signature(message: &[u8]) -> Signature {
    let signed = atomos_dns::tsig::read(message)
        .expect("a message")
        .expect("signed");
    assert_eq!(signed.signature.algorithm, hmac_sha256());
    Signature {
        time: signed.signature.signed,
        mac: signed.signature.mac,
        unsigned: signed.unsigned,
    }
}

/// `text` on the wire, which it is.
fn wire(text: &str) -> Vec<u8> {
    text.parse::<Name>().expect("a name").wire().to_vec()
}

/// What a server answers `request` with, `rcode` and `error` in it, signed as
/// RFC 8945 §5.3 has a server sign an answer: over the request's MAC, the
/// answer, and the signature's variables -- or, for a request it could not
/// believe, unsigned, with an empty MAC (§5.3.2).
fn answer(request: &[u8], rcode: u8, error: u16, time: u64) -> Vec<u8> {
    let asked = signature(request);
    // The zone section, as the request has it; no records.
    let mut answer = Message::reply_to(&message::read(&asked.unsigned).expect("a request"));
    answer.flags = answer.flags.with_rcode(rcode);
    signed_as_a_server(&asked, answer.bytes().expect("an answer"), error, time)
}

/// `answer`, a message with no additional record, signed as RFC 8945 §5.3
/// has a server sign one to the request `asked` -- or, for an error that
/// says the request could not be believed, unsigned (§5.3.2) -- `error`
/// in its signature and `time` its time.
fn signed_as_a_server(asked: &Signature, mut answer: Vec<u8>, error: u16, time: u64) -> Vec<u8> {
    let key_name = wire(KEY_NAME);
    let algorithm = hmac_sha256().wire().to_vec();
    let time48 = &time.to_be_bytes()[2..];
    let mac = if error == 16 || error == 17 {
        Vec::new()
    } else {
        let mut digested = u16::try_from(asked.mac.len())
            .expect("short")
            .to_be_bytes()
            .to_vec();
        digested.extend_from_slice(&asked.mac);
        digested.extend_from_slice(&answer);
        digested.extend_from_slice(&key_name);
        digested.extend_from_slice(&CLASS_ANY.to_be_bytes());
        digested.extend_from_slice(&0u32.to_be_bytes());
        digested.extend_from_slice(&algorithm);
        digested.extend_from_slice(time48);
        digested.extend_from_slice(&FUDGE.to_be_bytes());
        digested.extend_from_slice(&error.to_be_bytes());
        digested.extend_from_slice(&0u16.to_be_bytes());
        let tag: [u8; atomos_cryptography::mac::LENGTH] =
            atomos_cryptography::mac::Key::over(atomos_cryptography::digest::Sha2::Sha256, SECRET)
                .expect("a key")
                .sign(&digested)
                .expect("signed");
        tag.to_vec()
    };
    let mut data = algorithm;
    data.extend_from_slice(time48);
    data.extend_from_slice(&FUDGE.to_be_bytes());
    data.extend_from_slice(&u16::try_from(mac.len()).expect("short").to_be_bytes());
    data.extend_from_slice(&mac);
    data.extend_from_slice(&asked.unsigned[0..2]);
    data.extend_from_slice(&error.to_be_bytes());
    data.extend_from_slice(&0u16.to_be_bytes());
    answer[11] = 1;
    answer.extend_from_slice(&key_name);
    answer.extend_from_slice(&TYPE_TSIG.to_be_bytes());
    answer.extend_from_slice(&CLASS_ANY.to_be_bytes());
    answer.extend_from_slice(&0u32.to_be_bytes());
    answer.extend_from_slice(&u16::try_from(data.len()).expect("short").to_be_bytes());
    answer.extend_from_slice(&data);
    answer
}

/// The update section's records: what an update says, however its names
/// are written.
fn updates(message: &[u8]) -> Vec<Record> {
    message::read(message).expect("a message").authorities
}

/// `nsupdate` sending the update this crate sends, over TLS by [`HOST`]
/// with `certificate` its one root, to `server`; whether it believed the
/// answer.
fn nsupdate(server: &Server, certificate: &str) -> std::process::Output {
    let directory = tempfile::Builder::new()
        .prefix("atomos-dyndns-nsupdate-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let root = directory.path().join("root.pem");
    std::fs::write(&root, certificate).expect("the root written");
    let mut child = atomos_testkit::run::command("nsupdate")
        .args([
            "-v",
            "-S",
            "-A",
            &root.to_string_lossy(),
            "-H",
            HOST,
            "-y",
            &format!(
                "hmac-sha256:{KEY_NAME}:{}",
                atomos_cryptography::base64::encode(SECRET)
            ),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("nsupdate runs");
    child
        .stdin
        .take()
        .expect("its input")
        .write_all(
            format!(
                "server {} {}\nzone {ZONE}\nupdate delete {DOMAIN} A\n\
                 update add {DOMAIN} {} A {ADDRESS}\nsend\n",
                Ipv4Addr::LOCALHOST,
                server.port,
                update::TTL
            )
            .as_bytes(),
        )
        .expect("its script");
    child.wait_with_output().expect("nsupdate ends")
}

#[test]
#[ignore = "an oracle: needs nsupdate, and the mechanism stage runs it"]
fn nsupdate_signs_an_update_with_the_mac_this_signs_it_with() {
    let (server, certificate, listening) =
        serve_dns(|request| answer(request, 0, 0, signature(request).time));
    let ran = nsupdate(&server, &certificate);
    let request = listening.join().expect("served");
    assert!(
        ran.status.success(),
        "nsupdate believed the answer: {}",
        String::from_utf8_lossy(&ran.stderr)
    );
    let theirs = signature(&request);
    let (signed, mac) = tsig::sign(&theirs.unsigned, &key(), theirs.time).expect("signed");
    assert_eq!(mac, theirs.mac, "the MAC nsupdate's update carries");
    assert_eq!(signed, request, "the whole signed update, byte for byte");

    // And the update itself says what nsupdate's says.
    let id = u16::from_be_bytes([request[0], request[1]]);
    let ours = update::message(id, ZONE, DOMAIN, ADDRESS).expect("a message");
    assert_eq!(updates(&ours), updates(&theirs.unsigned));
    assert_eq!(
        message::read(&ours).expect("a message").questions,
        message::read(&theirs.unsigned)
            .expect("a message")
            .questions,
        "the zone"
    );
    assert_eq!(ours[2..12], theirs.unsigned[2..12], "the flags and counts");
}

#[test]
#[ignore = "an oracle: needs nsupdate, and the mechanism stage runs it"]
fn nsupdate_refuses_the_answers_this_refuses() {
    // The test's own signing is what nsupdate believes; one bit changed in
    // what it signed -- whether recursion is available, which means nothing
    // to an update -- and nsupdate does not.
    let (server, certificate, listening) = serve_dns(|request| {
        let mut answered = answer(request, 0, 0, signature(request).time);
        answered[3] ^= 0x80;
        answered
    });
    let ran = nsupdate(&server, &certificate);
    let request = listening.join().expect("served");
    let said = String::from_utf8_lossy(&ran.stderr);
    assert!(
        !ran.status.success() && said.contains("tsig verify failure"),
        "nsupdate refuses a forged answer for its signature: {said}"
    );
    let theirs = signature(&request);
    let mut forged = answer(&request, 0, 0, theirs.time);
    forged[3] ^= 0x80;
    assert_eq!(
        tsig::verify(&forged, &key(), &theirs.mac, theirs.time),
        Err(Unbelieved::Forged)
    );
}

#[test]
fn an_answer_changed_after_it_was_signed_is_forged() {
    // One bit of what the server signed changed on the way: whether
    // recursion is available, which means nothing to an update.
    let unsigned = update::message(0x4242, ZONE, DOMAIN, ADDRESS).expect("a message");
    let (request, _) = tsig::sign(&unsigned, &key(), now()).expect("signed");
    let theirs = signature(&request);
    let mut forged = answer(&request, 0, 0, theirs.time);
    assert_eq!(
        tsig::verify(&forged, &key(), &theirs.mac, theirs.time),
        Ok(())
    );
    forged[3] ^= 0x80;
    assert_eq!(
        tsig::verify(&forged, &key(), &theirs.mac, theirs.time),
        Err(Unbelieved::Forged)
    );
    // And the key says its name, never its secret.
    assert_eq!(
        format!("{:?}", key()),
        format!("Key {{ name: {KEY_NAME:?}, .. }}")
    );
}

/// An update this crate signs, and the server's answer to it, at `now`.
fn sent(
    rcode: u8,
    error: u16,
    answered_at: impl Fn(u64) -> u64 + Send + 'static,
) -> Result<(), Error> {
    let (server, certificate, listening) = serve_dns(move |request| {
        let asked = signature(request);
        let (again, _) = tsig::sign(&asked.unsigned, &key(), asked.time).expect("signed");
        assert_eq!(again, request, "signed as this crate signs");
        answer(request, rcode, error, answered_at(asked.time))
    });
    let result = update::send(
        &server,
        &client(&certificate),
        &key(),
        (ZONE, DOMAIN),
        ADDRESS,
        (0x4242, now()),
    );
    let request = listening.join().expect("served");
    assert_eq!(request[0..2], [0x42, 0x42], "the id it was given");
    assert_eq!(
        updates(&request)
            .last()
            .map(|record| (record.class, record.ttl, record.data.clone())),
        Some((CLASS_IN, update::TTL, Data::Address4(ADDRESS)))
    );
    result
}

#[test]
fn a_signed_answer_that_says_done_is_done() {
    sent(0, 0, |time| time).expect("kept");
}

/// A signed answer that says done and leaves the zone section out is done,
/// as RFC 2136 section 3.8 lets a server answer with every count zero; and
/// an answer that is no DNS message is said to be one. Technique:
/// equivalence partitioning, the two forms of an answer and a malformed
/// one. Oracle: RFC 2136 section 3.8.
#[test]
fn an_answer_without_its_zone_is_done_and_one_that_does_not_read_is_malformed() {
    let send = |server: &Server, certificate: &str| {
        update::send(
            server,
            &client(certificate),
            &key(),
            (ZONE, DOMAIN),
            ADDRESS,
            (0x4243, now()),
        )
    };
    let (server, certificate, listening) = serve_dns(|request| {
        let asked = signature(request);
        let mut answer = Message::reply_to(&message::read(&asked.unsigned).expect("a request"));
        answer.questions.clear();
        let time = asked.time;
        signed_as_a_server(&asked, answer.bytes().expect("an answer"), 0, time)
    });
    send(&server, &certificate).expect("kept");
    listening.join().expect("served");

    // The id and four bytes of a header: no message.
    let (server, certificate, listening) = serve_dns(|request| request[..6].to_vec());
    let malformed = send(&server, &certificate);
    assert!(
        matches!(malformed, Err(Error::Malformed(_))),
        "{malformed:?}"
    );
    listening.join().expect("served");
}

/// Every RCODE RFC 2136 section 2.2 gives, signed, and one it gives none
/// (equivalence classes, the RFC's table the oracle: refusals that only a
/// changed key, zone or server mend -- FORMERR, NOTIMP, REFUSED, NOTAUTH;
/// NOTZONE, which a zone asked for again may mend; the prerequisites'
/// codes, which this client never asks and so does not know; and a code
/// no update is answered with). SERVFAIL is the server's own trouble, below.
#[test]
fn a_signed_refusal_says_why() {
    for (rcode, why) in [
        (1, "FORMERR"),
        (4, "NOTIMP"),
        (5, "REFUSED"),
        (9, "NOTAUTH"),
    ] {
        match sent(rcode, 0, |time| time) {
            Err(Error::Refused(said)) => assert!(said.starts_with(why), "{said}"),
            other => panic!("rcode {rcode}: {other:?}"),
        }
    }
    let not_zone = sent(10, 0, |time| time);
    assert!(matches!(not_zone, Err(Error::NotZone)), "{not_zone:?}");
    // NXDOMAIN, YXDOMAIN, YXRRSET and NXRRSET answer a prerequisite, which
    // this client never sends; 15 is a code IANA has assigned nothing.
    for rcode in [3, 6, 7, 8, 15] {
        let unknown = sent(rcode, 0, |time| time);
        assert!(
            matches!(unknown, Err(Error::Unknown(code)) if code == rcode),
            "{unknown:?}"
        );
    }
    assert_eq!(
        sent(6, 0, |time| time).map_err(|error| error.to_string()),
        Err("the server answered with an error this client does not know (RCODE 6)".to_owned())
    );
}

#[test]
fn a_server_that_failed_in_itself_is_asked_again_rather_than_left() {
    // SERVFAIL is the server's own trouble: a refusal stops the program
    // until it starts anew, and this is not one.
    assert!(matches!(sent(2, 0, |time| time), Err(Error::Failed)));
}

#[test]
fn a_server_that_does_not_believe_the_key_stops_it() {
    // NOTAUTH with BADSIG or BADKEY, unsigned: nothing mends that but a key
    // changed here or there.
    for code in [16, 17] {
        assert!(
            matches!(
                sent(9, code, |time| time),
                Err(Error::Unbelieved(Unbelieved::Refused(_)))
            ),
            "{code}"
        );
    }
    // An error this client was not told of: refused, and said as unknown.
    assert!(
        matches!(
            sent(9, 22, |time| time),
            Err(Error::Unbelieved(Unbelieved::Refused(said))) if said.contains("does not know")
        ),
        "an unknown TSIG error"
    );
    // BADTIME is signed, and a clock set right mends it.
    assert!(matches!(
        sent(9, 18, |time| time),
        Err(Error::Unbelieved(Unbelieved::Clocks { .. }))
    ));
}

#[test]
fn an_answer_signed_too_long_ago_is_not_believed() {
    let late = u64::from(FUDGE) + 1;
    assert!(matches!(
        sent(0, 0, move |time| time - late),
        Err(Error::Unbelieved(Unbelieved::Late { .. }))
    ));
}

#[test]
fn an_answer_signed_with_another_key_or_unsigned_is_not_believed() {
    let (server, certificate, listening) =
        serve_dns(|request| answer(request, 0, 0, signature(request).time));
    let other = Key::new("someone-else.example.net", &atomos_secret::bytes(SECRET)).expect("a key");
    // The server here signs with KEY_NAME whatever the request was signed
    // with; the answer is then one the other key did not sign.
    let request_mac = {
        let result = update::send(
            &server,
            &client(&certificate),
            &other,
            (ZONE, DOMAIN),
            ADDRESS,
            (1, now()),
        );
        assert!(
            matches!(result, Err(Error::Unbelieved(Unbelieved::Stranger(_)))),
            "{result:?}"
        );
        signature(&listening.join().expect("served")).mac
    };
    assert_eq!(request_mac.len(), 32, "HMAC-SHA256's");

    let (server, certificate, listening) = serve_dns(|request| {
        // The answer as it was before it was signed, its signature gone.
        signature(&answer(request, 0, 0, signature(request).time)).unsigned
    });
    let result = update::send(
        &server,
        &client(&certificate),
        &key(),
        (ZONE, DOMAIN),
        ADDRESS,
        (2, now()),
    );
    listening.join().expect("served");
    assert!(
        matches!(result, Err(Error::Unbelieved(Unbelieved::Unsigned))),
        "{result:?}"
    );
}

/// The zone's question for `DOMAIN`, signed as this crate signs an update
/// (the request's MAC recomputed over what it carries, RFC 8945 section
/// 4.3), answered with the zone's SOA in the authority section -- signed
/// as a server signs an answer where `signing`, unsigned where not.
fn soa_answer(query: &[u8], signing: bool) -> Vec<u8> {
    let asked = signature(query);
    let (again, _) = tsig::sign(&asked.unsigned, &key(), asked.time).expect("signed");
    assert_eq!(
        again, query,
        "the zone's question signed as this crate signs"
    );
    let question = message::read(&asked.unsigned).expect("a question");
    assert_eq!(
        question
            .questions
            .iter()
            .map(|asked| (asked.name.to_string(), asked.kind, asked.class))
            .collect::<Vec<_>>(),
        [(DOMAIN.to_owned(), TYPE_SOA, CLASS_IN)]
    );
    let mut answer = Message::reply_to(&question);
    answer.flags = answer
        .flags
        .with(Flag::Authoritative, true)
        .with_rcode(RCODE_NXDOMAIN);
    answer.authorities.push(Record {
        name: ZONE.parse().expect("a name"),
        class: CLASS_IN,
        ttl: 3600,
        data: Data::StartOfAuthority {
            primary: "ns1.example.com".parse().expect("a name"),
            mailbox: "hostmaster.example.com".parse().expect("a name"),
            serial: 1,
            refresh: 3600,
            retry: 600,
            expire: 86400,
            minimum: 60,
        },
    });
    let answered = answer.bytes().expect("an answer");
    if signing {
        let time = asked.time;
        signed_as_a_server(&asked, answered, 0, time)
    } else {
        answered
    }
}

/// A primary that holds the TLS, takes the question and ends the stream
/// where its answer would begin (equivalence class: a stream that ends
/// between messages, RFC 1035 section 4.2.2) has not answered: said as out
/// of reach, with why -- never as an answer.
#[test]
fn a_primary_that_ends_the_stream_before_its_answer_is_said_out_of_reach() {
    let tls = tls::Server::self_certified(HOST).expect("a server's certificate");
    let certificate = tls.certificate().to_owned();
    let (port, accepted) = accepting();
    let listening = std::thread::spawn(move || {
        let mut stream = tls
            .accept(Uninterrupted::new(
                accepted.join().expect("accepted"),
                Timeout::Answer.duration(),
            ))
            .expect("the client's TLS");
        tcp::read(&mut stream)
            .expect("the question")
            .expect("one before the end");
        stream.close();
    });
    let server = Server {
        host: HOST.to_owned(),
        port,
    };
    let unanswered = update::zone_of(&server, &client(&certificate), &key(), DOMAIN, (10, now()));
    listening.join().expect("served");
    let Err(Error::Unreachable { source, .. }) = unanswered else {
        panic!("{unanswered:?}");
    };
    assert_eq!(source.kind(), std::io::ErrorKind::UnexpectedEof);
    assert_eq!(
        source.to_string(),
        "the server ended the connection without an answer"
    );
}

#[test]
fn the_zone_is_the_one_whose_soa_the_server_answers_with() {
    // A name within the zone: the SOA comes in the authority section.
    let (server, certificate, listening) = serve_dns(|query| soa_answer(query, true));
    assert_eq!(
        update::zone_of(&server, &client(&certificate), &key(), DOMAIN, (7, now()))
            .expect("a zone"),
        ZONE
    );
    listening.join().expect("served");

    // The same SOA unsigned is anybody's, and names no zone: one forged
    // answer must not send every update after it elsewhere (RFC 8945
    // section 5.4: an unsigned answer is not acceptable).
    let (server, certificate, listening) = serve_dns(|query| soa_answer(query, false));
    let unsigned = update::zone_of(&server, &client(&certificate), &key(), DOMAIN, (9, now()));
    assert!(
        matches!(unsigned, Err(Error::Unbelieved(Unbelieved::Unsigned))),
        "{unsigned:?}"
    );
    listening.join().expect("served");

    // An answer to another question is not taken for this one's.
    let (server, certificate, listening) = serve_dns(|query| {
        let mut answered = query.to_vec();
        answered[0] ^= 0xFF;
        answered
    });
    assert!(matches!(
        update::zone_of(&server, &client(&certificate), &key(), DOMAIN, (8, now())),
        Err(Error::Stranger)
    ));
    listening.join().expect("served");
}

/// What the client says first to the zone's primary, for the zone's question
/// and for the update alike: a TLS handshake record (RFC 9846 section 5.1:
/// type 22, a legacy version of 3.x) -- the server here hears the record
/// whole and answers in the clear, as a primary without TLS on the port
/// would, and is told nothing more and said as holding no TLS (equivalence
/// class: a primary that hears what is said first, and speaks no TLS).
#[test]
fn the_zone_s_question_and_the_update_open_with_tls() {
    for asked in ["the zone's question", "the update"] {
        let (port, accepted) = accepting();
        let heard = std::thread::spawn(move || {
            let mut stream = Uninterrupted::new(
                accepted.join().expect("accepted"),
                Timeout::Answer.duration(),
            );
            let mut first = [0u8; 5];
            stream.read_exact(&mut first).expect("what it said first");
            let mut record = vec![0u8; usize::from(u16::from_be_bytes([first[3], first[4]]))];
            stream.read_exact(&mut record).expect("its record");
            // A DNS message's length and a header, in the clear.
            let _ = stream.write_all(&[0, 12, 0, 0, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            let _ = stream.read_to_end(&mut Vec::new());
            first
        });
        let server = Server {
            host: HOST.to_owned(),
            port,
        };
        let unseen = tls::Server::self_certified(HOST).expect("a certificate");
        let client = client(unseen.certificate());
        let result = if asked == "the update" {
            update::send(
                &server,
                &client,
                &key(),
                (ZONE, DOMAIN),
                ADDRESS,
                (3, now()),
            )
        } else {
            update::zone_of(&server, &client, &key(), DOMAIN, (3, now())).map(|_| ())
        };
        let first = heard.join().expect("heard");
        assert_eq!(first[..2], [22, 3], "{asked}: a TLS handshake record");
        assert!(first[2] <= 4, "{asked}: TLS's version {first:?}");
        assert!(
            matches!(result, Err(Error::Untrusted { .. })),
            "{asked}: {result:?}"
        );
    }
}

/// A primary whose certificate proves another name, or that no root the
/// client trusts issued, is told nothing: the handshake ends before a byte
/// of DNS, and what the program says names the server, DNS over TLS, and
/// what the server needs (equivalence classes: the wrong name; an
/// untrusted issuer).
#[test]
fn a_primary_whose_certificate_does_not_prove_its_name_is_told_nothing() {
    let elsewhere = tls::Server::self_certified("ns1.example.net").expect("a certificate");
    let stranger = tls::Server::self_certified(HOST).expect("a certificate");
    for (shown, trusted) in [
        (&elsewhere, elsewhere.certificate().to_owned()),
        (&stranger, elsewhere.certificate().to_owned()),
    ] {
        let (port, accepted) = accepting();
        let refused = std::thread::scope(|scope| {
            let serving = scope.spawn(|| {
                shown
                    .accept(Uninterrupted::new(
                        accepted.join().expect("accepted"),
                        Timeout::Answer.duration(),
                    ))
                    .map(|_| ())
            });
            let server = Server {
                host: HOST.to_owned(),
                port,
            };
            let result = update::zone_of(&server, &client(&trusted), &key(), DOMAIN, (4, now()));
            assert!(serving.join().expect("served").is_err(), "no handshake");
            result
        });
        let Err(error) = refused else {
            panic!("a zone from a primary that proved nothing");
        };
        assert!(
            matches!(error, Error::Untrusted { .. }),
            "{}",
            atomos_error::said(&error)
        );
        assert!(
            atomos_error::said(&error).starts_with(&format!(
                "{HOST}:{port} held no TLS that proves it: the zone's primary takes updates over \
                 DNS over TLS (RFC 7858), with a certificate for the name or the address it is \
                 asked by -- BIND's `tls` and `listen-on port 853 tls`: TLS with {HOST}: \
                 certificate verify failed"
            )),
            "{}",
            atomos_error::said(&error)
        );
    }
}

/// A primary with nothing on its port -- one that answers on 53 alone --
/// is said as refusing the connection, with what the server needs
/// (equivalence class: no listener on DNS over TLS's port).
#[test]
fn a_primary_with_nothing_on_its_port_is_said_to_need_dns_over_tls() {
    // Bound and never listening, held to the test's end.
    let (_held, at) = atomos_testkit::listening::refusing();
    let port = at.port();
    let server = Server {
        host: HOST.to_owned(),
        port,
    };
    let unseen = tls::Server::self_certified(HOST).expect("a certificate");
    let Err(error) = update::zone_of(
        &server,
        &client(unseen.certificate()),
        &key(),
        DOMAIN,
        (5, now()),
    ) else {
        panic!("a zone from a port nothing listens on");
    };
    assert!(
        matches!(error, Error::Closed { .. }),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        atomos_error::said(&error).starts_with(&format!(
            "{HOST}:{port} refused the connection: the zone's primary takes updates over DNS over \
             TLS (RFC 7858), with a certificate for the name or the address it is asked by -- \
             BIND's `tls` and `listen-on port 853 tls`: "
        )),
        "{}",
        atomos_error::said(&error)
    );
}

/// A primary that cannot be reached at all -- here the limited broadcast
/// address, to which the kernel opens no stream (`ENETUNREACH`) -- is said
/// as out of reach with what the system said, never as one that refused
/// (equivalence class: a connection the network does not carry).
#[test]
fn a_primary_out_of_reach_is_said_with_what_the_system_said() {
    let server = Server {
        host: Ipv4Addr::BROADCAST.to_string(),
        port: atomos_dns::TLS_PORT,
    };
    let unseen = tls::Server::self_certified(HOST).expect("a certificate");
    let Err(error) = update::zone_of(
        &server,
        &client(unseen.certificate()),
        &key(),
        DOMAIN,
        (6, now()),
    ) else {
        panic!("a zone from an address no stream reaches");
    };
    assert!(
        matches!(error, Error::Unreachable { .. }),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        atomos_error::said(&error).starts_with("255.255.255.255:853: "),
        "{}",
        atomos_error::said(&error)
    );
}

/// A primary whose connection is cut inside the handshake -- here it reads
/// the first byte of the client's hello and closes, the rest unread, which
/// the kernel answers with a reset (RFC 9293 section 3.6.1) -- is said as
/// out of reach with what the system said, never as one that holds no TLS:
/// nothing is known to be wrong with the server's TLS (equivalence class: a
/// fault of the way to the server; a bound passed is the same class, which
/// the TLS client's own tests hold).
#[test]
fn a_primary_cut_off_inside_the_handshake_is_out_of_reach_not_without_tls() {
    let (port, accepted) = accepting();
    let cut = std::thread::spawn(move || {
        let mut stream = accepted.join().expect("accepted");
        stream.read_exact(&mut [0u8; 1]).expect("the hello begun");
    });
    let server = Server {
        host: HOST.to_owned(),
        port,
    };
    let unseen = tls::Server::self_certified(HOST).expect("a certificate");
    let refused = update::zone_of(
        &server,
        &client(unseen.certificate()),
        &key(),
        DOMAIN,
        (10, now()),
    );
    cut.join().expect("cut");
    let Err(error) = refused else {
        panic!("a zone from a primary that cut the connection");
    };
    let said = atomos_error::said(&error);
    match error {
        Error::Unreachable { source, .. } => {
            assert_eq!(source.kind(), std::io::ErrorKind::ConnectionReset, "{said}");
        }
        _ => panic!("not out of reach: {said}"),
    }
    assert!(
        said.starts_with(&format!(
            "{HOST}:{port}: TLS with {HOST}: the connection failed inside the handshake: "
        )),
        "{said}"
    );
}

/// A certificate of a server for `address` alone among its alternative
/// names -- an `iPAddress` (RFC 5280 section 4.2.1.6) -- issued by its
/// profile of the test world, a server's as the Web PKI issues one, under an
/// authority of its own, each over a P-384 key, valid for a day: the
/// authority's certificate, the server's certificate and its key, PEM.
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
fn certified_for_address(address: &str) -> (String, String, String) {
    use atomos_cryptography::certificate::Issuer;
    use atomos_cryptography::key::PrivateKey;
    use atomos_cryptography::policy::keys::KeyKind;
    use atomos_pki::profile::{self, Profile};
    let now = i64::try_from(now()).expect("a time certificates write");
    let (from, until) = (now - 60, now + 86_400);
    let signer = PrivateKey::made(KeyKind::TestServer).expect("a key");
    let authority = profile::issue(
        &Profile::WorldAuthority {
            name: "primary's authority",
        },
        &signer.public().expect("its public half"),
        Issuer::Itself(&signer),
        from,
        until,
    )
    .expect("an authority");
    let key = PrivateKey::made(KeyKind::TestServer).expect("a key");
    let certificate = profile::issue(
        &Profile::WorldServer {
            name: "primary",
            names: &[address],
        },
        &key.public().expect("its public half"),
        Issuer::Authority(&authority, &signer),
        from,
        until,
    )
    .expect("a certificate");
    (
        authority.pem().expect("its PEM"),
        certificate.pem().expect("its PEM"),
        key.pem().expect("its PEM").expose_secret().to_owned(),
    )
}

/// A primary asked by its IPv4 address is proved by its certificate's
/// address names (RFC 5280 section 4.2.1.6), as one asked by its name is by
/// its DNS names: under a certificate that names the address, the zone is
/// asked and found; under one that names another address, the primary is
/// told nothing (equivalence classes: the address named; another named).
#[test]
fn a_primary_asked_by_its_address_is_proved_by_the_address_its_certificate_names() {
    let asked = Ipv4Addr::LOCALHOST.to_string();
    for (named, proved) in [(asked.as_str(), true), ("127.0.0.2", false)] {
        let (authority, certificate, private) = certified_for_address(named);
        let shown =
            tls::Server::presenting(certificate.as_bytes(), private.as_bytes()).expect("a server");
        let (port, accepted) = accepting();
        let server = Server {
            host: asked.clone(),
            port,
        };
        let zone = std::thread::scope(|scope| {
            let serving = scope.spawn(|| {
                let mut stream = shown.accept(Uninterrupted::new(
                    accepted.join().expect("accepted"),
                    Timeout::Answer.duration(),
                ))?;
                let request = tcp::read(&mut stream)
                    .expect("a message")
                    .expect("one before the end");
                tcp::write(&mut stream, &soa_answer(&request, true)).expect("answered");
                let _ = stream.read_to_end(&mut Vec::new());
                Ok::<(), tls::Error>(())
            });
            let zone = update::zone_of(&server, &client(&authority), &key(), DOMAIN, (11, now()));
            let handshake = serving.join().expect("served");
            assert_eq!(handshake.is_ok(), proved, "{named}: {handshake:?}");
            zone
        });
        match zone {
            Ok(zone) if proved => assert_eq!(zone, ZONE, "{named}"),
            Err(error @ Error::Untrusted { .. }) if !proved => {
                let said = atomos_error::said(&error);
                assert!(
                    said.starts_with(&format!(
                        "{asked}:{port} held no TLS that proves it: the zone's primary takes \
                         updates over DNS over TLS (RFC 7858), with a certificate for the name or \
                         the address it is asked by -- BIND's `tls` and `listen-on port 853 tls`: \
                         TLS with {asked}: certificate verify failed"
                    )),
                    "{said}"
                );
            }
            other => panic!(
                "{named}: {:?}",
                other.map_err(|error| atomos_error::said(&error))
            ),
        }
    }
}

/// A primary by an IPv6 address alone is said as out of reach, as the
/// program speaks to the zone's primary over IPv4 -- the address it keeps is
/// an A record's -- and nothing is sent (equivalence class: no IPv4 address
/// for the server; the oracle is the message, and no lookup made: an address
/// written out is its own).
#[test]
fn a_primary_by_an_ipv6_address_alone_is_said_as_out_of_reach() {
    let server = Server {
        host: std::net::Ipv6Addr::LOCALHOST.to_string(),
        port: atomos_dns::TLS_PORT,
    };
    let unseen = tls::Server::self_certified(HOST).expect("a certificate");
    let Err(error) = update::zone_of(
        &server,
        &client(unseen.certificate()),
        &key(),
        DOMAIN,
        (7, now()),
    ) else {
        panic!("a zone from a server with no IPv4 address");
    };
    assert!(
        matches!(error, Error::Unreachable { .. }),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(
        atomos_error::said(&error),
        "::1:853: it has no IPv4 address"
    );
}

/// A domain that is no name a message carries -- a label longer than 63
/// bytes -- asks the primary nothing: said as malformed before any
/// connection, which the port nobody listens on would have refused
/// (boundary value: a label of 64 bytes, RFC 1035 §2.3.4).
#[test]
fn a_domain_no_message_carries_asks_the_primary_nothing() {
    let (_held, at) = atomos_testkit::listening::refusing();
    let server = Server {
        host: HOST.to_owned(),
        port: at.port(),
    };
    let unseen = tls::Server::self_certified(HOST).expect("a certificate");
    let domain = format!("{}.example.com", "a".repeat(64));
    let Err(error) = update::zone_of(
        &server,
        &client(unseen.certificate()),
        &key(),
        &domain,
        (8, now()),
    ) else {
        panic!("a zone for a domain that is no name");
    };
    assert!(
        matches!(error, Error::Malformed(_)),
        "{}",
        atomos_error::said(&error)
    );
}
