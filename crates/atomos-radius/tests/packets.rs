// SPDX-License-Identifier: Apache-2.0

//! RADIUS/1.1's packets and attributes, read and written (decision 0390):
//! the RFCs' own example packets read as RADIUS/1.1 reads them, each rule
//! of a packet's form refused where it is broken, and what a packet is
//! made of.
//!
//! Technique: known answers, equivalence partitions and boundaries of each
//! rule; oracles: RFC 2865 section 7.1's and RFC 5997 section 6's example
//! packets and their decoding there, RFC 9765 sections 4.1 and 5.2, RFC
//! 3579 section 3.1, RFC 2865 sections 3, 5 and 5.33.

mod common;

use std::net::{Ipv4Addr, Ipv6Addr};

use atomos_radius::attribute::{
    Attribute, EXTENDED_TYPE_1, ErrorCause, MESSAGE_AUTHENTICATOR, ORIGINAL_PACKET_CODE, Octets,
    Piece, Text, Unfit, Unknown,
};
use atomos_radius::packet::{self, Code, Packet, Token, Unmade};
use atomos_radius::{Error, Fault, HEADER, LONGEST, VALUE_LONGEST};

use common::octets;

/// A piece of an EAP packet of `bytes`.
fn piece(bytes: &[u8]) -> Piece {
    Piece::new(bytes.to_vec()).expect("at most 253 bytes")
}

/// The bytes of hexadecimal `text`, its spaces and line ends aside.
fn bytes(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
    digits
        .chunks(2)
        .map(|pair| {
            u8::from_str_radix(std::str::from_utf8(pair).expect("ASCII"), 16).expect("a byte")
        })
        .collect()
}

/// RFC 2865 section 7.1's Access-Request, as the RFC prints it.
const RFC_2865_ACCESS_REQUEST: &str = "01 00 00 38 0f 40 3f 94 73 97 80 57 bd 83 d5 cb
    98 f4 22 7a 01 06 6e 65 6d 6f 02 12 0d be 70 8d 93 d4 13 ce 31 96 e4 3f 78 2a 0a ee 04 06
    c0 a8 01 10 05 06 00 00 00 03";

/// Verifies: decision 0390, RFC 9765 section 4.1 (the header's fourth to
/// eighth byte are the Token, the rest of the old Authenticator ignored;
/// the attributes unchanged).
#[test]
fn rfc_2865_s_access_request_reads_as_its_rfc_decodes_its_attributes() {
    let read = Packet::read(&bytes(RFC_2865_ACCESS_REQUEST)).expect("a packet");
    assert_eq!(read.code(), Code::AccessRequest);
    assert_eq!(read.token(), Token([0x0f, 0x40, 0x3f, 0x94]));
    assert_eq!(
        read.attributes(),
        [
            Attribute::UserName(octets(b"nemo")),
            // User-Password, which atomos neither sends nor reads: its bytes.
            Attribute::Unknown(
                Unknown::new(2, bytes("0d be 70 8d 93 d4 13 ce 31 96 e4 3f 78 2a 0a ee"))
                    .expect("an attribute"),
            ),
            Attribute::NasIpAddress(Ipv4Addr::new(192, 168, 1, 16)),
            Attribute::NasPort(3),
        ]
    );
    assert_eq!(read.invalid(), []);
}

/// Verifies: RFC 9765 section 4.1 (Reserved-1 and Reserved-2 are written
/// as noughts: no Identifier, no Authenticator).
#[test]
fn a_packet_read_is_written_with_its_reserved_fields_as_noughts() {
    let original = bytes(RFC_2865_ACCESS_REQUEST);
    let written = Packet::read(&original).expect("a packet").bytes();
    let mut expected = original.clone();
    expected[1] = 0;
    expected[8..HEADER].fill(0);
    assert_eq!(written, expected);
    assert_eq!(Packet::read(&written), Packet::read(&original));
}

/// Verifies: decision 0390 (an attribute of a type atomos does not type is
/// kept as its bytes): RFC 2865 section 7.1's Access-Accept.
#[test]
fn rfc_2865_s_access_accept_keeps_the_login_attributes_as_their_bytes() {
    let read = Packet::read(&bytes(
        "02 00 00 26 86 fe 22 0e 76 24 ba 2a 10 05 f6 bf 9b 55 e0 b2 06 06 00 00 00 01
         0f 06 00 00 00 00 0e 06 c0 a8 01 03",
    ))
    .expect("a packet");
    assert_eq!(read.code(), Code::AccessAccept);
    assert_eq!(
        read.attributes(),
        [
            Attribute::ServiceType(1),
            Attribute::Unknown(Unknown::new(15, vec![0; 4]).expect("Login-Service")),
            Attribute::Unknown(Unknown::new(14, vec![192, 168, 1, 3]).expect("Login-IP-Host")),
        ]
    );
}

/// Verifies: RFC 9765 section 5.2 (a Message-Authenticator received is an
/// invalid attribute, kept apart and never written): RFC 5997 section 6's
/// Status-Server.
#[test]
fn rfc_5997_s_status_server_keeps_its_message_authenticator_apart_and_never_writes_it() {
    let read = Packet::read(&bytes(
        "0c da 00 26 8a 54 f4 68 6f b3 94 c5 28 66 e3 02 18 5d 06 23 50 12
         5a 66 5e 2e 1e 84 11 f3 e2 43 82 20 97 c8 4f a3",
    ))
    .expect("a packet");
    assert_eq!(read.code(), Code::StatusServer);
    assert_eq!(read.token(), Token([0x8a, 0x54, 0xf4, 0x68]));
    assert_eq!(read.attributes(), []);
    let [invalid] = read.invalid() else {
        panic!("one invalid attribute: {:?}", read.invalid());
    };
    assert_eq!(invalid.kind(), MESSAGE_AUTHENTICATOR);
    assert_eq!(
        invalid.value(),
        bytes("5a 66 5e 2e 1e 84 11 f3 e2 43 82 20 97 c8 4f a3")
    );
    assert_eq!(
        read.bytes(),
        bytes("0c 00 00 14 8a 54 f4 68 00 00 00 00 00 00 00 00 00 00 00 00")
    );
}

/// A packet's header of `code` and `length`, the token 1 2 3 4, and
/// `attributes` after it.
fn packet_of(code: u8, length: u16, attributes: &[u8]) -> Vec<u8> {
    let mut bytes = vec![code, 0];
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(&[1, 2, 3, 4]);
    bytes.extend_from_slice(&[0; 12]);
    bytes.extend_from_slice(attributes);
    bytes
}

/// A packet of `code` whose Length is its bytes, with `attributes`.
fn whole(code: u8, attributes: &[u8]) -> Vec<u8> {
    let length = u16::try_from(HEADER + attributes.len()).expect("a length");
    packet_of(code, length, attributes)
}

/// Verifies: RFC 2865 sections 3 and 5, draft-ietf-radext-radiusdtls-bis-18
/// section 3.12 (each rule of a packet's form refused where it breaks, at
/// its byte, and only a code no packet has keeps the connection).
/// Technique: a partition per rule, its boundary.
#[test]
fn each_rule_of_a_packet_s_form_is_refused_at_its_byte() {
    let cases: [(Vec<u8>, Error); 9] = [
        (vec![1, 0, 0], Error::new(3, Fault::HeaderCutShort)),
        (
            packet_of(1, 19, &[])[..19].to_vec(),
            Error::new(2, Fault::LengthBelowHeader(19)),
        ),
        (
            packet_of(1, 4097, &[]),
            Error::new(2, Fault::LengthAboveLongest(4097)),
        ),
        (
            packet_of(1, 21, &[]),
            Error::new(2, Fault::LengthUnlike { said: 21, held: 20 }),
        ),
        (whole(99, &[]), Error::new(0, Fault::Code(99))),
        (whole(1, &[1]), Error::new(20, Fault::AttributeCutShort)),
        (whole(1, &[1, 1]), Error::new(21, Fault::AttributeLength(1))),
        (
            whole(1, &[1, 4, 7]),
            Error::new(21, Fault::AttributePastEnd),
        ),
        (
            whole(1, &[79, 3, 1, 1, 3, 9, 79, 3, 2]),
            Error::new(20, Fault::EapMessageApart),
        ),
    ];
    for (bytes, refused) in cases {
        assert_eq!(Packet::read(&bytes), Err(refused), "{bytes:02x?}");
        assert_eq!(
            refused.ends_the_connection(),
            !matches!(refused.fault, Fault::Code(_)),
        );
    }
    assert_eq!(
        Error::new(2, Fault::LengthBelowHeader(19)).to_string(),
        "a Length of 19, below the header's 20 bytes at byte 2"
    );
}

/// Verifies: RFC 2865 section 3 (a packet of the longest length is read,
/// of the shortest too). Technique: boundaries.
#[test]
fn a_packet_of_the_header_alone_and_one_of_4096_bytes_are_read() {
    assert_eq!(
        Packet::read(&whole(12, &[])).map(|packet| packet.attributes().len()),
        Ok(0)
    );
    let mut attributes = Vec::new();
    while attributes.len() + 255 <= LONGEST - HEADER {
        attributes.extend_from_slice(&[26, 255]);
        attributes.extend_from_slice(&[7; 253]);
    }
    let left = LONGEST - HEADER - attributes.len();
    attributes.extend_from_slice(&[26, u8::try_from(left).expect("a length")]);
    attributes.resize(LONGEST - HEADER, 7);
    let read = Packet::read(&whole(1, &attributes)).expect("4096 bytes");
    assert_eq!(read.bytes().len(), LONGEST);
}

/// Verifies: RFC 6929 section 2.8 (an attribute of a typed kind in a form
/// its type does not have is invalid: kept apart, the packet read on).
/// Technique: a partition per data type; oracle: RFC 8044's data types.
#[test]
fn an_attribute_in_a_form_its_type_does_not_have_is_kept_apart() {
    for (kind, value) in [
        (5_u8, vec![0; 3]),
        (4, vec![0; 5]),
        (95, vec![0; 15]),
        (18, vec![0xff]),
        (18, Vec::new()),
        (1, Vec::new()),
        (MESSAGE_AUTHENTICATOR, vec![0; 16]),
        (EXTENDED_TYPE_1, vec![ORIGINAL_PACKET_CODE, 1]),
    ] {
        let mut attribute = vec![kind, u8::try_from(value.len() + 2).expect("a length")];
        attribute.extend_from_slice(&value);
        let read = Packet::read(&whole(1, &attribute)).expect("a packet");
        assert!(read.attributes().is_empty(), "{kind}");
        assert_eq!(read.invalid().len(), 1, "{kind}");
        assert_eq!(
            (read.invalid()[0].kind(), read.invalid()[0].value()),
            (kind, &value[..])
        );
    }
}

/// Verifies: decision 0390 (every typed attribute reads back as itself).
/// Technique: one of each variant; oracle: RFC 2865 section 5's types.
#[test]
fn every_typed_attribute_is_written_and_read_back_as_itself() {
    let attributes = vec![
        Attribute::UserName(octets(b"host/switch-1")),
        Attribute::NasIpAddress(Ipv4Addr::new(192, 0, 2, 1)),
        Attribute::NasPort(7),
        Attribute::ServiceType(2),
        Attribute::FramedMtu(1400),
        Attribute::ReplyMessage(Text::new("welcome".to_owned()).expect("text")),
        Attribute::State(octets(&[1, 2, 3])),
        Attribute::Class(octets(&[4])),
        Attribute::SessionTimeout(86_400),
        Attribute::TerminationAction(1),
        Attribute::CalledStationId(octets(b"00-00-5E-00-53-01")),
        Attribute::CallingStationId(octets(b"00-00-5E-00-53-02")),
        Attribute::NasIdentifier(octets(b"switch-1")),
        Attribute::NasPortType(15),
        Attribute::EapMessage(piece(&[2, 1, 0, 5, 1])),
        Attribute::NasPortId(Text::new("lan3".to_owned()).expect("text")),
        Attribute::NasIpv6Address(Ipv6Addr::LOCALHOST),
        Attribute::ErrorCause(ErrorCause::UNSUPPORTED_EXTENSION),
        Attribute::ProxyState(octets(&[9])),
        Attribute::Unknown(Unknown::new(26, vec![0, 0, 0, 9]).expect("a vendor's")),
    ];
    let made = Packet::new(Code::AccessRequest, Token([9; 4]), attributes).expect("a packet");
    assert_eq!(Packet::read(&made.bytes()), Ok(made.clone()));
    assert_eq!(made.attributes()[5].kind(), 18);
    assert_eq!(
        made.attributes().iter().map(Attribute::size).sum::<usize>() + HEADER,
        made.bytes().len()
    );
}

/// Verifies: RFC 2865 section 5 (values of one to 253 bytes), RFC 9765
/// section 5.2 and 5.5 (no Message-Authenticator and no
/// Original-Packet-Code can be made). Technique: boundaries.
#[test]
fn an_attribute_value_is_one_to_253_bytes_and_none_of_the_forbidden_types() {
    assert_eq!(
        Octets::new(vec![0; VALUE_LONGEST]).map(|octets| octets.as_bytes().len()),
        Ok(253)
    );
    assert_eq!(Octets::new(vec![0; 254]), Err(Unfit::TooLong(254)));
    assert_eq!(Text::new(String::new()), Err(Unfit::Empty));
    assert_eq!(
        Text::new("x".to_owned()).map(|text| text.as_str().len()),
        Ok(1)
    );
    assert_eq!(Unknown::new(26, vec![0; 254]), Err(Unfit::TooLong(254)));
    assert_eq!(
        Unknown::new(26, Vec::new()).map(|unknown| unknown.value().len()),
        Ok(0)
    );
    assert_eq!(
        Unknown::new(EXTENDED_TYPE_1, vec![ORIGINAL_PACKET_CODE]),
        Err(Unfit::Forbidden(EXTENDED_TYPE_1))
    );
    assert_eq!(
        Unknown::new(EXTENDED_TYPE_1, vec![5]).map(|unknown| unknown.kind()),
        Ok(EXTENDED_TYPE_1)
    );
    assert_eq!(Unknown::new(79, vec![1]), Err(Unfit::Typed(79)));
    assert_eq!(
        Unfit::Forbidden(80).to_string(),
        "the type 80, which RADIUS/1.1 never sends"
    );
}

/// Verifies: RFC 2865 section 3 and RFC 3579 section 3.1 (a packet is
/// made at most 4096 bytes long, its EAP-Messages together).
/// Technique: boundaries; partition.
#[test]
fn a_packet_is_made_whole_or_not_at_all() {
    let full = |count: usize| vec![Attribute::State(octets(&[0; VALUE_LONGEST])); count];
    // Sixteen of 255 bytes and the header: 4100.
    assert_eq!(
        Packet::new(Code::AccessAccept, Token::NONE, full(16)),
        Err(Unmade::TooLong(4100))
    );
    assert!(Packet::new(Code::AccessAccept, Token::NONE, full(15)).is_ok());
    let apart = vec![
        Attribute::EapMessage(piece(&[1])),
        Attribute::State(octets(&[1])),
        Attribute::EapMessage(piece(&[2])),
    ];
    assert_eq!(
        Packet::new(Code::AccessChallenge, Token::NONE, apart),
        Err(Unmade::EapMessageApart)
    );
}

/// Verifies: RFC 2865 section 5.33 (an answer carries its request's
/// Proxy-State attributes unchanged and in order) and RFC 9765 section
/// 4.2.1 (the answer carries its request's token).
#[test]
fn an_answer_carries_its_request_s_token_and_proxy_states_in_order() {
    let request = Packet::new(
        Code::AccessRequest,
        Token([5, 6, 7, 8]),
        vec![
            Attribute::ProxyState(octets(b"first")),
            Attribute::UserName(octets(b"nemo")),
            Attribute::ProxyState(octets(b"second")),
        ],
    )
    .expect("a request");
    let answer = request
        .answer(
            Code::AccessReject,
            vec![Attribute::ReplyMessage(
                Text::new("no".to_owned()).expect("text"),
            )],
        )
        .expect("an answer");
    assert_eq!(answer.code(), Code::AccessReject);
    assert_eq!(answer.token(), Token([5, 6, 7, 8]));
    assert_eq!(
        answer.attributes(),
        [
            Attribute::ReplyMessage(Text::new("no".to_owned()).expect("text")),
            Attribute::ProxyState(octets(b"first")),
            Attribute::ProxyState(octets(b"second")),
        ]
    );
}

/// Verifies: RFC 3579 section 3.1 (an EAP packet is split into
/// EAP-Messages of 253 bytes and joined in order). Technique: boundaries
/// of the split.
#[test]
fn an_eap_packet_is_carried_in_pieces_of_253_bytes_and_joined_in_order() {
    for (length, pieces) in [(0, 0), (1, 1), (253, 1), (254, 2), (506, 2), (507, 3)] {
        let eap: Vec<u8> = (0..length)
            .map(|at| u8::try_from(at % 251).expect("a byte"))
            .collect();
        let carried = packet::eap_messages(&eap);
        assert_eq!(carried.len(), pieces, "{length}");
        // Another attribute before them, which carries no EAP.
        let mut attributes = vec![Attribute::State(octets(b"state"))];
        attributes.extend(carried);
        let packet = Packet::new(Code::AccessChallenge, Token::NONE, attributes).expect("a packet");
        assert_eq!(packet.eap(), (length > 0).then_some(eap), "{length}");
    }
}

/// Verifies: decision 0390 (every code atomos reads has its number and its
/// word). Technique: exhaustive over the 256 numbers; oracle: RFC 2865
/// section 3, RFC 5176 section 3, RFC 7930 section 4.
#[test]
fn every_code_is_its_number_and_no_other_number_is_a_code() {
    let known: Vec<u8> = (0..=u8::MAX)
        .filter(|number| Code::of(*number).is_some())
        .collect();
    assert_eq!(known, [1, 2, 3, 4, 5, 11, 12, 40, 41, 42, 43, 44, 45, 52]);
    for code in Code::ALL {
        assert_eq!(Code::of(code.number()), Some(code));
    }
    assert_eq!(Code::StatusServer.word(), "Status-Server");
    let words: Vec<&str> = Code::ALL.iter().map(|code| code.word()).collect();
    assert_eq!(
        words,
        [
            "Access-Request",
            "Access-Accept",
            "Access-Reject",
            "Accounting-Request",
            "Accounting-Response",
            "Access-Challenge",
            "Status-Server",
            "Disconnect-Request",
            "Disconnect-ACK",
            "Disconnect-NAK",
            "CoA-Request",
            "CoA-ACK",
            "CoA-NAK",
            "Protocol-Error",
        ]
    );
}

/// Verifies: RFC 3579 section 2.1 (an authenticator's EAP-Start, an
/// EAP-Message of no data, is read as the EAP packet of no byte, and
/// written back alike). Technique: boundary; oracle: RFC 3579.
#[test]
fn an_eap_start_is_read_as_an_empty_eap_packet_and_written_back() {
    // An Access-Request of 22 bytes, Token 9, its one attribute EAP-Message
    // of Length 2.
    let mut bytes = vec![1, 0, 0, 22, 0, 0, 0, 9];
    bytes.extend_from_slice(&[0; 12]);
    bytes.extend_from_slice(&[79, 2]);
    let read = Packet::read(&bytes).expect("an Access-Request");
    assert_eq!(read.attributes(), [Attribute::EapMessage(Piece::start())]);
    assert_eq!(read.eap(), Some(Vec::new()));
    assert_eq!(read.bytes(), bytes);
}

/// Verifies: CONTRIBUTING §5d rule 48 (a Token, no secret, shows its four
/// bytes in hex). Technique: a known answer.
#[test]
fn a_token_s_debug_shows_its_four_bytes_in_hex() {
    assert_eq!(
        format!("{:?}", Token([0x8a, 0x54, 0xf4, 0x08])),
        "Token(8a54f408)"
    );
}
