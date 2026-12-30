// SPDX-License-Identifier: Apache-2.0

//! What the listener's integration tests share: the request an instance
//! sends first, and the issuer they stand in for -- each call it reads,
//! what the call asks, and a reply written as the wire carries it --, and
//! a connection with no room left for what is sent on it.

use std::io::{BufRead, ErrorKind, Write};
use std::os::unix::net::UnixStream;

use atomos_instance_channel::{Enrolment, Octets, Request};
use atomos_varlink::message::{Call, Message};

/// An enrolment: an endorsement certificate and an attestation key, each
/// short and well within its field's bound.
pub(crate) fn enrolment() -> Request {
    Request::Enrolment(Enrolment {
        endorsement_certificate: Octets::new(vec![0x30; 40]).expect("short"),
        attestation_key: Octets::new(vec![0x01; 20]).expect("short"),
    })
}

/// What a call asks: its method, the instance it names as JSON writes it,
/// and each other parameter's text, by name.
pub(crate) type Asked = (String, Option<String>, Vec<(String, String)>);

/// What the call of [`enrolment`] for the instance `cid` asks: its fields
/// in base64 as RFC 4648 section 4 writes them, worked out by hand.
pub(crate) fn enrolment_asked(cid: u64) -> Asked {
    (
        "de.ts13.atomos.InstanceIssuer.Enrol".to_owned(),
        Some(cid.to_string()),
        vec![
            ("attestation_key".to_owned(), "AQEB".repeat(6) + "AQE="),
            (
                "endorsement_certificate".to_owned(),
                "MDAw".repeat(13) + "MA==",
            ),
        ],
    )
}

/// What `call` asks.
pub(crate) fn asked(call: &Call) -> Asked {
    let mut fields: Vec<(String, String)> = call
        .parameters
        .iter()
        .filter(|(name, _)| *name != "instance")
        .map(|(name, value)| (name.clone(), value.as_str().unwrap_or("").to_owned()))
        .collect();
    fields.sort();
    (
        call.method.clone(),
        call.parameters.get("instance").map(ToString::to_string),
        fields,
    )
}

/// The next call the issuer reads from `stream`, read to its NUL: none
/// where the listener closed its connection first.
pub(crate) fn called(stream: &mut impl BufRead) -> Option<Call> {
    let mut bytes = Vec::new();
    if stream.read_until(0, &mut bytes).expect("read") == 0 {
        return None;
    }
    assert_eq!(bytes.pop(), Some(0), "a call ended by its NUL");
    match atomos_varlink::message::read(&bytes) {
        Ok(Message::Call(call)) => Some(call),
        other => panic!("no call: {other:?}"),
    }
}

/// `json`, a reply, as the wire carries it: its NUL last.
pub(crate) fn sent(json: &str) -> Vec<u8> {
    let mut bytes = json.as_bytes().to_vec();
    bytes.push(0);
    bytes
}

/// Fills what the kernel holds for `stream`'s peer with bytes the peer has
/// not read, until it takes no more: how many.
pub(crate) fn filled(stream: &UnixStream) -> usize {
    stream.set_nonblocking(true).expect("not waiting");
    let block = [0xaa; 4096];
    let mut written = 0;
    loop {
        match (&mut &*stream).write(&block) {
            Ok(count) => written += count,
            Err(error) if error.kind() == ErrorKind::WouldBlock => return written,
            Err(error) => panic!("{}", atomos_error::said(&error)),
        }
    }
}
