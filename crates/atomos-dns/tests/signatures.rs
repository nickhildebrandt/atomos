// SPDX-License-Identifier: Apache-2.0

//! A transaction signature's framing (RFC 8945, decision 0271): what its
//! MAC is computed over (section 4.3), a message with its signature
//! appended (section 4.2), and a signed message split back into its
//! signature and the message as it was signed (sections 4.3.2 and 5.4).
//!
//! The oracle for what is covered is the layout of section 4.3.3, written
//! here byte by byte; for signing and reading, each undoes the other.

mod common;

use atomos_dns::message::{self, CLASS_ANY, Data, Message, Question, Record, TYPE_SOA, TYPE_TSIG};
use atomos_dns::name::Name;
use atomos_dns::tsig::{self, BADTIME, Signature, Signed, hmac_sha256};
use atomos_dns::{Error, Fault};

use common::name;

/// A signature of HMAC-SHA256 at `signed` with a fudge of 300 and a MAC of
/// four bytes, for a message of id 0x1234.
fn signature(signed: u64) -> Signature {
    Signature {
        algorithm: hmac_sha256(),
        signed,
        fudge: 300,
        mac: vec![1, 2, 3, 4],
        original_id: 0x1234,
        error: 0,
        other: Vec::new(),
    }
}

/// An update of id 0x1234 for the zone `example.com`.
fn update() -> Vec<u8> {
    let mut flags = message::Flags::default();
    flags = flags.with_opcode(message::OPCODE_UPDATE);
    Message {
        id: 0x1234,
        flags,
        questions: vec![Question {
            name: name("example.com"),
            kind: TYPE_SOA,
            class: message::CLASS_IN,
        }],
        ..Message::default()
    }
    .bytes()
    .expect("an update")
}

#[test]
fn the_algorithm_is_named_as_rfc_8945_names_it() {
    assert_eq!(hmac_sha256(), name("hmac-sha256"));
    assert_eq!(hmac_sha256().wire(), b"\x0bhmac-sha256\x00");
}

#[test]
fn a_mac_covers_the_request_s_mac_the_message_and_the_variables_in_canonical_form() {
    let unsigned = update();
    let mut signing = signature(0x0000_6000_0001);
    signing.algorithm = name("HMAC-SHA256");
    signing.error = BADTIME;
    signing.other = vec![0, 0, 0x60, 0, 0, 2];
    let covered = tsig::covered(
        Some(&[0xAA, 0xBB]),
        &unsigned,
        &name("Key.Example"),
        &signing,
    )
    .expect("covered");
    // RFC 8945 section 4.3.3: the request's MAC after its length, the
    // message, then the key's name, class ANY, TTL 0, the algorithm's name,
    // the time in 48 bits, the fudge, the error, and the other data after
    // its length. Names in canonical form; the signature's MAC not at all.
    let mut expected = vec![0, 2, 0xAA, 0xBB];
    expected.extend_from_slice(&unsigned);
    expected.extend_from_slice(b"\x03key\x07example\x00");
    expected.extend_from_slice(&[0, 255, 0, 0, 0, 0]);
    expected.extend_from_slice(b"\x0bhmac-sha256\x00");
    expected.extend_from_slice(&[0, 0, 0x60, 0, 0, 1, 1, 44, 0, 18, 0, 6]);
    expected.extend_from_slice(&[0, 0, 0x60, 0, 0, 2]);
    assert_eq!(covered, expected);
    let request = tsig::covered(None, &unsigned, &name("key.example"), &signing).expect("covered");
    assert_eq!(request, expected[4..], "a request covers no MAC before it");
}

#[test]
fn what_no_signature_carries_is_refused_where_it_would_go() {
    let unsigned = update();
    let key = name("key");
    assert_eq!(
        tsig::covered(Some(&vec![0; 65_536]), &unsigned, &key, &signature(0)),
        Err(Error::new(0, Fault::DataTooLong))
    );
    // After the message, the key's 5 bytes, class, TTL and the algorithm's
    // 13 bytes.
    let time = unsigned.len() + 5 + 6 + 13;
    assert_eq!(
        tsig::covered(None, &unsigned, &key, &signature(1 << 48)),
        Err(Error::new(time, Fault::TimeBeyond48Bits))
    );
    let mut long = signature(0);
    long.other = vec![0; 65_536];
    assert_eq!(
        tsig::covered(None, &unsigned, &key, &long),
        Err(Error::new(time + 10, Fault::DataTooLong))
    );
    assert_eq!(
        tsig::signed(&unsigned[..11], &key, &signature(0)),
        Err(Error::new(0, Fault::HeaderCutShort))
    );
    let mut full = unsigned.clone();
    full[10..12].copy_from_slice(&[0xFF, 0xFF]);
    assert_eq!(
        tsig::signed(&full, &key, &signature(0)),
        Err(Error::new(10, Fault::SectionTooLong))
    );
    assert_eq!(
        tsig::signed(&unsigned, &key, &signature(1 << 48)).map_err(|error| error.fault),
        Err(Fault::TimeBeyond48Bits)
    );
    // A signature appended to a message near the longest makes it longer
    // than any message (RFC 1035 section 4.2).
    let mut near = unsigned.clone();
    near.resize(65_535 - 10, 0);
    assert_eq!(
        tsig::signed(&near, &key, &signature(0)),
        Err(Error::new(65_535, Fault::MessageTooLong))
    );
}

#[test]
fn a_signature_appended_is_the_message_s_last_record_and_read_back_off_it() {
    let unsigned = update();
    let key = name("key.example");
    let signed = tsig::signed(&unsigned, &key, &signature(1_700_000_000)).expect("signed");
    assert_eq!(signed[..10], unsigned[..10]);
    assert_eq!(signed[10..12], [0, 1], "one additional record more");
    assert_eq!(signed[12..unsigned.len()], unsigned[12..]);
    let read = message::read(&signed).expect("a message");
    assert_eq!(
        read.additionals,
        [Record {
            name: key.clone(),
            class: CLASS_ANY,
            ttl: 0,
            data: Data::TransactionSignature(signature(1_700_000_000)),
        }]
    );
    assert_eq!(read.additionals[0].kind(), TYPE_TSIG);
    // A forwarder may change the id (section 4.3.2): the message as it was
    // signed has the id the signature says.
    let mut forwarded = signed;
    forwarded[0..2].copy_from_slice(&[0xBE, 0xEF]);
    assert_eq!(
        tsig::read(&forwarded),
        Ok(Some(Signed {
            key,
            signature: signature(1_700_000_000),
            unsigned,
        }))
    );
}

#[test]
fn a_message_that_ends_with_no_signature_has_none_and_one_that_is_none_is_refused() {
    let unsigned = update();
    assert_eq!(tsig::read(&unsigned), Ok(None));
    let with_other = Message {
        additionals: vec![Record {
            name: Name::root(),
            class: 1232,
            ttl: 0,
            data: Data::Other {
                kind: message::TYPE_OPT,
                data: Vec::new(),
            },
        }],
        ..Message::default()
    }
    .bytes()
    .expect("a message");
    assert_eq!(tsig::read(&with_other), Ok(None));
    assert_eq!(
        tsig::read(&unsigned[..11]),
        Err(Error::new(0, Fault::HeaderCutShort))
    );
}
