// SPDX-License-Identifier: Apache-2.0

//! EAPOL's PDUs read and written (IEEE 802.1X): the header's
//! three fields, the body its length counts, the medium's padding after
//! it, the versions and packet types a station may send.
//!
//! Each test names the requirement it verifies. The expected values come
//! from the PDU's format as `wpa_supplicant` writes it -- the octets of
//! `wpa_supplicant` 2.10's EAPOL-Start and Response/Identity as it sends
//! them (`eapol_version=1`, its default), laid out by hand from that
//! format, which IEEE 802.1X-2020's clauses 11.3 to 11.5 lay out alike
//! (read since: decision 0433's note of 2027-01-01).

use atomos_port_access::eapol::{self, Error, Kind, PAE_GROUP, Pdu, Station, VERSION};
use proptest::prelude::*;

/// `wpa_supplicant`'s EAPOL-Start: version 1, type 1, no body.
const START: [u8; 4] = [0x01, 0x01, 0x00, 0x00];

/// `wpa_supplicant`'s Response/Identity of "user" to request 1, padded by the
/// Ethernet card to the 46 octets of a frame's least payload.
fn identity_padded() -> Vec<u8> {
    let mut octets = vec![
        0x01, 0x00, 0x00, 0x09, // version 1, EAPOL-EAP, nine octets
        0x02, 0x01, 0x00, 0x09, 0x01, b'u', b's', b'e', b'r',
    ];
    octets.resize(46, 0);
    octets
}

/// Verifies: REQ-NET-813. Technique: partition. Oracle: specification.
/// Partition over what a station sends: a Start, an EAP packet with the
/// medium's padding behind it, a Logoff.
#[test]
fn a_start_an_eap_packet_and_a_logoff_read_as_they_were_sent() {
    let start = Pdu::read(&START).expect("a Start reads");
    assert_eq!(
        (start.version(), start.kind(), start.body()),
        (1, Kind::Start, &[][..])
    );

    let padded = identity_padded();
    let eap = Pdu::read(&padded).expect("a padded EAP packet reads");
    assert_eq!(eap.kind(), Kind::Eap);
    assert_eq!(
        eap.body(),
        &padded[4..13],
        "the body is what its length counts, never the padding"
    );

    let logoff = Pdu::read(&[0x02, 0x02, 0x00, 0x00]).expect("a Logoff reads");
    assert_eq!((logoff.version(), logoff.kind()), (2, Kind::Logoff));
}

/// Verifies: REQ-NET-813. Technique: boundary. Oracle: specification.
/// Boundary of the header: three octets are none, four are one.
#[test]
fn fewer_octets_than_a_header_are_no_pdu() {
    assert_eq!(Pdu::read(&START[..3]), Err(Error::HeaderCutShort(3)));
    assert_eq!(Pdu::read(&[]), Err(Error::HeaderCutShort(0)));
    assert!(Pdu::read(&START).is_ok());
}

/// Verifies: REQ-NET-813. Technique: boundary. Oracle: specification.
/// Boundary of the body: a length one past the octets is refused, one that
/// ends exactly at them reads.
#[test]
fn a_body_length_past_the_octets_is_refused() {
    let octets = [0x03, 0x00, 0x00, 0x02, 0xaa];
    assert_eq!(
        Pdu::read(&octets),
        Err(Error::BodyCutShort { said: 2, held: 1 })
    );
    let whole = [0x03, 0x00, 0x00, 0x01, 0xaa];
    assert_eq!(Pdu::read(&whole).map(|pdu| pdu.body()), Ok(&[0xaa][..]));
}

/// Verifies: REQ-NET-813. Technique: partition. Oracle: specification.
/// Partition over versions: 0, which no edition defines, the editions' 1
/// to 3, and later ones -- each read as this authenticator's own, as
/// hostapd reads them.
#[test]
fn every_version_reads_as_the_authenticator_s_own() {
    for version in [0, 1, 2, 3, 4, 0xff] {
        let octets = [version, 0x01, 0x00, 0x00];
        let read = Pdu::read(&octets).expect("a version reads");
        assert_eq!(read.version(), version);
        assert_eq!(read.kind(), Kind::Start);
    }
}

/// Verifies: REQ-NET-813. Technique: partition. Oracle: specification.
/// Partition over packet types: each the standard defines by its number, and an
/// undefined one kept as its number.
#[test]
fn each_packet_type_reads_as_its_kind() {
    let defined = [
        (0, Kind::Eap),
        (1, Kind::Start),
        (2, Kind::Logoff),
        (3, Kind::Key),
        (4, Kind::EncapsulatedAsfAlert),
        (5, Kind::Mka),
        (6, Kind::AnnouncementGeneric),
        (7, Kind::AnnouncementSpecific),
        (8, Kind::AnnouncementRequest),
        (9, Kind::Other(9)),
        (0xff, Kind::Other(0xff)),
    ];
    for (octet, kind) in defined {
        assert_eq!(Kind::of(octet), kind);
        assert_eq!(kind.octet(), octet);
        let octets = [VERSION, octet, 0, 0];
        let read = Pdu::read(&octets).expect("every type reads");
        assert_eq!(read.kind(), kind, "{kind}");
    }
}

/// Verifies: REQ-NET-813. Technique: partition. Oracle: specification.
/// What the authenticator writes is its own version's, its body counted.
#[test]
fn a_pdu_written_is_version_three_with_its_body_counted() {
    let written = eapol::write(Kind::Eap, &[0x03, 0x07, 0x00, 0x04]).expect("a body writes");
    assert_eq!(written, [3, 0, 0, 4, 0x03, 0x07, 0x00, 0x04]);
}

/// Verifies: REQ-NET-813. Technique: boundary. Oracle: specification.
/// Boundary of a body's length: 65,535 octets write, one more does not.
#[test]
fn a_body_longer_than_its_length_can_count_is_refused() {
    let longest = vec![0; usize::from(u16::MAX)];
    assert!(eapol::write(Kind::Eap, &longest).is_ok());
    let longer = vec![0; usize::from(u16::MAX) + 1];
    assert_eq!(
        eapol::write(Kind::Eap, &longer),
        Err(Error::BodyTooLong(usize::from(u16::MAX) + 1))
    );
}

/// Verifies: REQ-NET-813. Technique: partition. Oracle: specification.
/// The PAE group address is a group's; a station's own address is not.
#[test]
fn the_group_address_is_no_station_s() {
    assert!(!PAE_GROUP.individual());
    assert!(Station([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]).individual());
    assert_eq!(PAE_GROUP.to_string(), "01:80:c2:00:00:03");
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-NET-813. Technique: property. Oracle: relation.
    /// Property: whatever is written reads back as itself, its version this
    /// authenticator's.
    #[test]
    fn a_pdu_written_reads_back(octet in any::<u8>(), body in proptest::collection::vec(any::<u8>(), 0..1600)) {
        let kind = Kind::of(octet);
        let written = eapol::write(kind, &body).expect("a body this short writes");
        let read = Pdu::read(&written).expect("a PDU written reads");
        prop_assert_eq!(read.version(), VERSION);
        prop_assert_eq!(read.kind(), kind);
        prop_assert_eq!(read.body(), &body[..]);
    }

    /// Verifies: REQ-NET-813. Technique: property. Oracle: invariant.
    /// Property: any octets read or refused, and a body read lies within
    /// them, exactly as long as its length says.
    #[test]
    fn any_octets_read_within_their_bounds(octets in proptest::collection::vec(any::<u8>(), 0..64)) {
        if let Ok(read) = Pdu::read(&octets) {
            let said = usize::from(u16::from_be_bytes([octets[2], octets[3]]));
            prop_assert_eq!(read.body().len(), said);
            prop_assert!(4 + said <= octets.len());
        }
    }
}

/// Verifies: REQ-NET-813. Technique: partition. Oracle: specification.
/// Each kind is named as the standard names it, and each refusal says the
/// rule the octets broke.
#[test]
fn kinds_and_refusals_say_what_they_are() {
    let names = [
        (Kind::Eap, "EAPOL-EAP"),
        (Kind::Start, "EAPOL-Start"),
        (Kind::Logoff, "EAPOL-Logoff"),
        (Kind::Key, "EAPOL-Key"),
        (Kind::EncapsulatedAsfAlert, "EAPOL-Encapsulated-ASF-Alert"),
        (Kind::Mka, "EAPOL-MKA"),
        (Kind::AnnouncementGeneric, "EAPOL-Announcement (Generic)"),
        (Kind::AnnouncementSpecific, "EAPOL-Announcement (Specific)"),
        (Kind::AnnouncementRequest, "EAPOL-Announcement-Req"),
        (Kind::Other(9), "the packet type 9"),
    ];
    for (kind, name) in names {
        assert_eq!(kind.to_string(), name);
    }
    let refusals = [
        (
            Error::HeaderCutShort(3),
            "3 octets, fewer than an EAPOL header's four",
        ),
        (
            Error::BodyCutShort { said: 2, held: 1 },
            "a Packet Body Length of 2 with 1 octets after the header",
        ),
        (
            Error::BodyTooLong(70_000),
            "a body of 70000 octets, more than a Packet Body Length counts",
        ),
    ];
    for (refusal, text) in refusals {
        assert_eq!(refusal.to_string(), text);
    }
}
