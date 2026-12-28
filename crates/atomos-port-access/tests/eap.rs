// SPDX-License-Identifier: Apache-2.0

//! EAP's packets as an authenticator in pass-through reads them (RFC 3748,
//! section 4): code, identifier, length and a request's or response's type,
//! the identity of a Response/Identity, and the three packets it writes.
//!
//! Each test names the requirement it verifies; EAP is passed through
//! unread but for its header, no method inside (decision 0433). The
//! expected values come from RFC 3748 sections 4, 4.1, 4.2 and 5.1.

use atomos_port_access::eap::{self, Code, Error, IDENTITY, Packet};
use proptest::prelude::*;

/// Verifies: REQ-NET-813. Technique: partition. Oracle: specification.
/// Partition over codes: a request, a response, a success, a failure and
/// a code RFC 3748 does not define.
#[test]
fn each_code_reads_with_its_type_where_it_has_one() {
    let request = Packet::read(&[1, 7, 0, 6, 13, 0x20]).expect("an EAP-TLS start reads");
    assert_eq!(
        (request.code(), request.identifier(), request.kind()),
        (Code::Request, 7, Some(13))
    );
    let response = Packet::read(&[2, 7, 0, 5, 3]).expect("a Nak reads");
    assert_eq!(
        (response.code(), response.kind()),
        (Code::Response, Some(3))
    );
    let succeeded = eap::success(9);
    let success = Packet::read(&succeeded).expect("a success reads");
    assert_eq!((success.code(), success.kind()), (Code::Success, None));
    let failed = eap::failure(9);
    let failure = Packet::read(&failed).expect("a failure reads");
    assert_eq!(failure.code(), Code::Failure);
    let initiate = Packet::read(&[5, 1, 0, 4]).expect("an unknown code reads, to be discarded");
    assert_eq!((initiate.code(), initiate.kind()), (Code::Other(5), None));
}

/// Verifies: REQ-NET-813. Technique: partition. Oracle: specification.
/// A Response/Identity says its identity as it came; no other packet says
/// one.
#[test]
fn a_response_identity_says_its_identity() {
    let octets = [2, 1, 0, 9, IDENTITY, b'u', b's', b'e', b'r'];
    let response = Packet::read(&octets).expect("reads");
    assert_eq!(response.identity(), Some(&b"user"[..]));
    let empty = Packet::read(&[2, 1, 0, 5, IDENTITY]).expect("an empty identity reads");
    assert_eq!(empty.identity(), Some(&b""[..]));
    let asked = eap::request_identity(1);
    let request = Packet::read(&asked).expect("reads");
    assert_eq!(request.identity(), None, "a request asks, says nothing");
}

/// Verifies: REQ-NET-813. Technique: boundary. Oracle: specification.
/// Boundary of the Length: below four, past the octets, a request without
/// its type, a success with data -- each refused.
#[test]
fn a_length_that_breaks_section_four_is_refused() {
    assert_eq!(Packet::read(&[1, 1, 0]), Err(Error::HeaderCutShort(3)));
    assert_eq!(
        Packet::read(&[1, 1, 0, 3]),
        Err(Error::LengthBelowHeader(3))
    );
    assert_eq!(
        Packet::read(&[1, 1, 0, 9, 1]),
        Err(Error::LengthPastOctets { said: 9, held: 5 })
    );
    assert_eq!(Packet::read(&[2, 1, 0, 4]), Err(Error::TypeMissing));
    assert_eq!(
        Packet::read(&[3, 1, 0, 5, 0]),
        Err(Error::DataAfterOutcome(5))
    );
}

/// Verifies: REQ-NET-813. Technique: boundary. Oracle: specification.
/// Octets past the Length are the link's padding: the packet is exactly
/// its Length (RFC 3748, section 4.1).
#[test]
fn padding_after_the_length_is_no_part_of_the_packet() {
    let octets = [3, 2, 0, 4, 0, 0, 0, 0];
    let success = Packet::read(&octets).expect("reads");
    assert_eq!(success.octets(), &octets[..4]);
}

/// Verifies: REQ-NET-813. Technique: partition. Oracle: specification.
/// The packets the authenticator writes, octet by octet (RFC 3748 sections
/// 4.1, 4.2 and 5.1).
#[test]
fn the_written_packets_are_section_four_s() {
    assert_eq!(eap::request_identity(0x2a), [1, 0x2a, 0, 5, 1]);
    assert_eq!(eap::success(0x2a), [3, 0x2a, 0, 4]);
    assert_eq!(eap::failure(0x2a), [4, 0x2a, 0, 4]);
    for code in [
        Code::Request,
        Code::Response,
        Code::Success,
        Code::Failure,
        Code::Other(6),
    ] {
        assert_eq!(Code::of(code.octet()), code, "{code}");
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-NET-813. Technique: property. Oracle: invariant.
    /// Property: any octets read or refused; a packet read is exactly as
    /// long as its Length and lies within them.
    #[test]
    fn any_octets_read_within_their_length(octets in proptest::collection::vec(any::<u8>(), 0..32)) {
        if let Ok(read) = Packet::read(&octets) {
            let said = usize::from(u16::from_be_bytes([octets[2], octets[3]]));
            prop_assert_eq!(read.octets().len(), said);
            prop_assert_eq!(read.octets(), &octets[..said]);
            prop_assert_eq!(read.identifier(), octets[1]);
        }
    }
}

/// Verifies: REQ-NET-813. Technique: partition. Oracle: specification.
/// Each code is named as RFC 3748 names it, and each refusal says the rule
/// the octets broke.
#[test]
fn codes_and_refusals_say_what_they_are() {
    let names = [
        (Code::Request, "Request"),
        (Code::Response, "Response"),
        (Code::Success, "Success"),
        (Code::Failure, "Failure"),
        (Code::Other(5), "the code 5"),
    ];
    for (code, name) in names {
        assert_eq!(code.to_string(), name);
    }
    let refusals = [
        (
            Error::HeaderCutShort(2),
            "2 octets, fewer than an EAP header's four",
        ),
        (
            Error::LengthBelowHeader(3),
            "a Length of 3, below an EAP header's four octets",
        ),
        (
            Error::LengthPastOctets { said: 9, held: 5 },
            "a Length of 9 with 5 octets received",
        ),
        (Error::TypeMissing, "a request or response without its type"),
        (
            Error::DataAfterOutcome(5),
            "a Success or Failure of Length 5, which is four",
        ),
    ];
    for (refusal, text) in refusals {
        assert_eq!(refusal.to_string(), text);
    }
}
