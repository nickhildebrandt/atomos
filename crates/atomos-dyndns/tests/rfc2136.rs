// SPDX-License-Identifier: Apache-2.0

//! The signed update (RFC 2136, RFC 8945) held to BIND's `nsupdate`, which
//! is what an operator keeps a zone with by hand (§7): an update this crate
//! signs carries the MAC nsupdate's would, says what nsupdate's says, and an
//! answer nsupdate believes is one this crate believes -- and one it does
//! not, for each way an answer can be wrong.
//!
//! The server here answers on the loopback, one connection at a time. Its
//! signing of an answer is the test's own, and is held to nsupdate first:
//! nsupdate exits with success only for an answer it believes.

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use atomos_dyndns::tsig::{self, ALGORITHM, FUDGE, Key, Unbelieved};
use atomos_dyndns::update::{self, Error, Server};
use atomos_dyndns::wire::{self, CLASS_ANY, CLASS_IN, Record, TYPE_A, TYPE_SOA, TYPE_TSIG};
use atomos_testkit::timeout::Timeout;

const KEY_NAME: &str = "office-update.example.net";
const SECRET: &[u8; 32] = b"0123456789abcdef0123456789abcdef";
const ZONE: &str = "example.com";
const DOMAIN: &str = "office.example.com";
const ADDRESS: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);

fn key() -> Key {
    Key::new(KEY_NAME, SECRET).expect("a key")
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs()
}

/// A server on the loopback that takes one connection, reads one message,
/// writes what `answer` makes of it, and hands back the message.
fn serve_dns(
    answer: impl FnOnce(&[u8]) -> Vec<u8> + Send + 'static,
) -> (Server, JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
    let port = listener.local_addr().expect("its address").port();
    listener.set_nonblocking(true).expect("not blocking");
    let handle = std::thread::spawn(move || {
        let deadline = Instant::now() + Timeout::Answer.duration();
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "nobody connected");
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(error) => panic!("accepting: {error}"),
            }
        };
        stream.set_nonblocking(false).expect("blocking");
        stream
            .set_read_timeout(Some(Timeout::Answer.duration()))
            .expect("a timeout");
        let request = read_message(&mut stream);
        let answered = answer(&request);
        let length = u16::try_from(answered.len()).expect("short");
        stream
            .write_all(&[&length.to_be_bytes()[..], &answered].concat())
            .expect("answered");
        // Until the client has read it and gone.
        let mut rest = Vec::new();
        let _ = stream.read_to_end(&mut rest);
        request
    });
    let server = Server {
        host: Ipv4Addr::LOCALHOST.to_string(),
        port,
    };
    (server, handle)
}

fn read_message(stream: &mut TcpStream) -> Vec<u8> {
    let mut prefix = [0u8; 2];
    stream.read_exact(&mut prefix).expect("a length");
    let mut message = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
    stream.read_exact(&mut message).expect("a message");
    message
}

/// A message's TSIG record, read: when it was signed, its MAC, and the
/// message as it was before it was signed.
struct Signature {
    time: u64,
    mac: Vec<u8>,
    unsigned: Vec<u8>,
}

fn signature(message: &[u8]) -> Signature {
    let [_, _, additional] = wire::records(message).expect("a message");
    let record = additional.last().expect("an additional record");
    assert_eq!(
        (record.kind, record.class),
        (TYPE_TSIG, CLASS_ANY),
        "signed"
    );
    let (algorithm, after) = wire::read_name(message, record.data.start).expect("its algorithm");
    assert_eq!(algorithm, ALGORITHM);
    let time = message[after..after + 6]
        .iter()
        .fold(0u64, |value, byte| value << 8 | u64::from(*byte));
    let size = usize::from(u16::from_be_bytes([message[after + 8], message[after + 9]]));
    let mac = message[after + 10..after + 10 + size].to_vec();
    let rest = after + 10 + size;
    let mut unsigned = message[..record.start].to_vec();
    let count = u16::from_be_bytes([unsigned[10], unsigned[11]]) - 1;
    unsigned[10..12].copy_from_slice(&count.to_be_bytes());
    unsigned[0..2].copy_from_slice(&message[rest..rest + 2]);
    Signature {
        time,
        mac,
        unsigned,
    }
}

/// What a server answers `request` with, `rcode` and `error` in it, signed as
/// RFC 8945 §5.3 has a server sign an answer: over the request's MAC, the
/// answer, and the signature's variables -- or, for a request it could not
/// believe, unsigned, with an empty MAC (§5.3.2).
fn answer(request: &[u8], rcode: u8, error: u16, time: u64) -> Vec<u8> {
    let asked = signature(request);
    // The zone section, as the request has it; no records.
    let (_, after_zone) = wire::read_name(&asked.unsigned, wire::HEADER).expect("a zone");
    let mut answer = asked.unsigned[..after_zone + 4].to_vec();
    answer[2] = 0x80 | (asked.unsigned[2] & 0x78);
    answer[3] = rcode;
    answer[4..12].copy_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    let key_name = wire::name(KEY_NAME).expect("a name");
    let algorithm = wire::name(ALGORITHM).expect("a name");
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
        let secret = openssl::pkey::PKey::hmac(SECRET).expect("a key");
        let mut signer =
            openssl::sign::Signer::new(openssl::hash::MessageDigest::sha256(), &secret)
                .expect("a signer");
        signer.update(&digested).expect("signed");
        signer.sign_to_vec().expect("signed")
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

/// The update section's records, each its owner, type, class, TTL and data:
/// what an update says, however its names are written.
fn updates(message: &[u8]) -> Vec<(String, u16, u16, u32, Vec<u8>)> {
    let [_, updates, _] = wire::records(message).expect("a message");
    updates
        .iter()
        .map(|record: &Record| {
            let ttl = &message[record.data.start - 6..record.data.start - 2];
            (
                record.name.clone(),
                record.kind,
                record.class,
                u32::from_be_bytes(ttl.try_into().expect("four bytes")),
                message[record.data.clone()].to_vec(),
            )
        })
        .collect()
}

/// `nsupdate` sending the update this crate sends, by TCP, to `server`;
/// whether it believed the answer.
fn nsupdate(server: &Server) -> std::process::Output {
    let mut child = Command::new("nsupdate")
        .args([
            "-v",
            "-y",
            &format!(
                "hmac-sha256:{KEY_NAME}:{}",
                openssl::base64::encode_block(SECRET)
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
                server.host,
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
    let (server, listening) = serve_dns(|request| answer(request, 0, 0, signature(request).time));
    let ran = nsupdate(&server);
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
        wire::read_name(&ours, wire::HEADER).expect("a zone"),
        wire::read_name(&theirs.unsigned, wire::HEADER).expect("a zone")
    );
    assert_eq!(ours[2..12], theirs.unsigned[2..12], "the flags and counts");
}

#[test]
#[ignore = "an oracle: needs nsupdate, and the mechanism stage runs it"]
fn nsupdate_refuses_the_answers_this_refuses() {
    // The test's own signing is what nsupdate believes; one bit changed in
    // what it signed -- whether recursion is available, which means nothing
    // to an update -- and nsupdate does not.
    let (server, listening) = serve_dns(|request| {
        let mut answered = answer(request, 0, 0, signature(request).time);
        answered[3] ^= 0x80;
        answered
    });
    let ran = nsupdate(&server);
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
    let (server, listening) = serve_dns(move |request| {
        let asked = signature(request);
        let (again, _) = tsig::sign(&asked.unsigned, &key(), asked.time).expect("signed");
        assert_eq!(again, request, "signed as this crate signs");
        answer(request, rcode, error, answered_at(asked.time))
    });
    let result = update::send(&server, &key(), (ZONE, DOMAIN), ADDRESS, (0x4242, now()));
    let request = listening.join().expect("served");
    assert_eq!(request[0..2], [0x42, 0x42], "the id it was given");
    assert_eq!(
        updates(&request).last().map(|(_, kind, class, ttl, data)| (
            *kind,
            *class,
            *ttl,
            data.clone()
        )),
        Some((TYPE_A, CLASS_IN, update::TTL, ADDRESS.octets().to_vec()))
    );
    result
}

#[test]
fn a_signed_answer_that_says_done_is_done() {
    sent(0, 0, |time| time).expect("kept");
}

#[test]
fn a_signed_refusal_says_why() {
    for (rcode, why) in [(5, "REFUSED"), (9, "NOTAUTH"), (10, "NOTZONE")] {
        match sent(rcode, 0, |time| time) {
            Err(Error::Refused(said)) => assert!(said.starts_with(why), "{said}"),
            other => panic!("rcode {rcode}: {other:?}"),
        }
    }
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
    for error in [16, 17] {
        assert!(
            matches!(
                sent(9, error, |time| time),
                Err(Error::Unbelieved(Unbelieved::Refused(_)))
            ),
            "{error}"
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
    let (server, listening) = serve_dns(|request| answer(request, 0, 0, signature(request).time));
    let other = Key::new("someone-else.example.net", SECRET).expect("a key");
    // The server here signs with KEY_NAME whatever the request was signed
    // with; the answer is then one the other key did not sign.
    let request_mac = {
        let result = update::send(&server, &other, (ZONE, DOMAIN), ADDRESS, (1, now()));
        assert!(
            matches!(result, Err(Error::Unbelieved(Unbelieved::Stranger(_)))),
            "{result:?}"
        );
        signature(&listening.join().expect("served")).mac
    };
    assert_eq!(request_mac.len(), 32, "HMAC-SHA256's");

    let (server, listening) = serve_dns(|request| {
        let mut answered = answer(request, 0, 0, signature(request).time);
        let record = wire::records(&answered).expect("an answer")[2]
            .last()
            .expect("its signature")
            .start;
        answered.truncate(record);
        answered[11] = 0;
        answered
    });
    let result = update::send(&server, &key(), (ZONE, DOMAIN), ADDRESS, (2, now()));
    listening.join().expect("served");
    assert!(
        matches!(result, Err(Error::Unbelieved(Unbelieved::Unsigned))),
        "{result:?}"
    );
}

#[test]
fn the_zone_is_the_one_whose_soa_the_server_answers_with() {
    // A name within the zone: the SOA comes in the authority section.
    let (server, listening) = serve_dns(|query| {
        let (asked, after) = wire::read_name(query, wire::HEADER).expect("a question");
        assert_eq!(asked, DOMAIN);
        assert_eq!(
            query[after..after + 4],
            [&TYPE_SOA.to_be_bytes()[..], &CLASS_IN.to_be_bytes()].concat()
        );
        let mut answered = query[..after + 4].to_vec();
        answered[2] = 0x84;
        answered[3] = 0x03;
        answered[8..10].copy_from_slice(&1u16.to_be_bytes());
        answered.extend_from_slice(&wire::name(ZONE).expect("a name"));
        answered.extend_from_slice(&TYPE_SOA.to_be_bytes());
        answered.extend_from_slice(&CLASS_IN.to_be_bytes());
        answered.extend_from_slice(&3600u32.to_be_bytes());
        let mut soa = wire::name("ns1.example.com").expect("a name");
        soa.extend_from_slice(&wire::name("hostmaster.example.com").expect("a name"));
        for value in [1u32, 3600, 600, 86400, 60] {
            soa.extend_from_slice(&value.to_be_bytes());
        }
        answered.extend_from_slice(&u16::try_from(soa.len()).expect("short").to_be_bytes());
        answered.extend_from_slice(&soa);
        answered
    });
    assert_eq!(update::zone_of(&server, DOMAIN, 7).expect("a zone"), ZONE);
    listening.join().expect("served");

    // An answer to another question is not taken for this one's.
    let (server, listening) = serve_dns(|query| {
        let mut answered = query.to_vec();
        answered[0] ^= 0xFF;
        answered
    });
    assert!(matches!(
        update::zone_of(&server, DOMAIN, 8),
        Err(Error::Malformed(_))
    ));
    listening.join().expect("served");
}
