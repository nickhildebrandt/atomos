// SPDX-License-Identifier: Apache-2.0

//! The LLDP receiver's reader (`engine::lldp`, roadmap M21.6) held to IEEE
//! 802.1AB-2016: a frame as a switch sends it read whole; each group
//! address named and any other destination, a group address as the source,
//! a VLAN tag and another ethertype refused; every TLV's length at its
//! bounds; the mandatory TLVs' order, a missing one, a second one and a
//! second of an optional TLV that comes once; a TLV past the frame's end;
//! the End Of LLDPDU TLV absent, followed by padding and by bytes that are
//! none; the texts' policy; a shutdown LLDPDU as a neighbour leaving; the
//! identifiers and addresses as a person reads them; and, as properties,
//! any bytes read or refused, every frame the standard's layout writes read
//! as itself, and every frame read written again by that layout and read
//! back the same.

mod common;

use std::num::NonZeroU16;

use atomos_network_manager::engine::interface;
use atomos_network_manager::engine::lldp::{
    Capabilities, ChassisIdentifier, ChassisSubtype, ETHERTYPE, Error, Frame, Group, Heard,
    LONGEST, MOST_MANAGEMENT_ADDRESSES, ManagementAddress, Msap, NEAREST_BRIDGE,
    NEAREST_CUSTOMER_BRIDGE, NEAREST_NON_TPMR_BRIDGE, Neighbour, Numbering, PortIdentifier,
    PortSubtype, Tlv, read,
};
use atomos_network_manager::engine::neighbours::Change;
use atomos_network_manager::hosting::reply::{self, Told};
use proptest::collection::vec;
use proptest::prelude::{any, prop_assert, prop_assert_eq, prop_oneof, proptest};
use proptest::strategy::{Just, Strategy};

use common::tlv;

/// The switch's own address, its frames' source and its chassis.
const SWITCH: [u8; 6] = [0x00, 0x1c, 0x73, 0xaa, 0xbb, 0xcc];

/// Where the first TLV after the mandatory three starts in a frame of
/// [`mandatory`]: the header's 14 bytes, the Chassis ID's 9, the Port ID's
/// 12 and the Time To Live's 4.
const FIRST_OPTIONAL: usize = 39;

/// The chassis subtypes by their numbers (table 8-2).
const CHASSIS_SUBTYPES: [(u8, ChassisSubtype); 7] = [
    (1, ChassisSubtype::ChassisComponent),
    (2, ChassisSubtype::InterfaceAlias),
    (3, ChassisSubtype::PortComponent),
    (4, ChassisSubtype::MacAddress),
    (5, ChassisSubtype::NetworkAddress),
    (6, ChassisSubtype::InterfaceName),
    (7, ChassisSubtype::LocallyAssigned),
];

/// The port subtypes by their numbers (table 8-3).
const PORT_SUBTYPES: [(u8, PortSubtype); 7] = [
    (1, PortSubtype::InterfaceAlias),
    (2, PortSubtype::PortComponent),
    (3, PortSubtype::MacAddress),
    (4, PortSubtype::NetworkAddress),
    (5, PortSubtype::InterfaceName),
    (6, PortSubtype::AgentCircuitIdentifier),
    (7, PortSubtype::LocallyAssigned),
];

/// An untagged frame from `source` to `destination` holding `lldpdu`.
fn untagged(destination: [u8; 6], source: [u8; 6], lldpdu: &[u8]) -> Vec<u8> {
    [&destination[..], &source, &ETHERTYPE.to_be_bytes(), lldpdu].concat()
}

/// A frame from the switch to the nearest bridge holding `tlvs`.
fn frame(tlvs: &[Vec<u8>]) -> Vec<u8> {
    untagged(NEAREST_BRIDGE, SWITCH, &tlvs.concat())
}

/// The switch's Chassis ID TLV: its MAC address.
fn chassis_tlv() -> Vec<u8> {
    tlv(1, &[&[4][..], &SWITCH].concat())
}

/// The switch's Port ID TLV: its interface's name.
fn port_tlv() -> Vec<u8> {
    tlv(2, b"\x05Ethernet1")
}

/// A Time To Live TLV of `seconds`.
fn lifetime_tlv(seconds: u16) -> Vec<u8> {
    tlv(3, &seconds.to_be_bytes())
}

/// The mandatory TLVs, a Time To Live of 120 s.
fn mandatory() -> Vec<Vec<u8>> {
    vec![chassis_tlv(), port_tlv(), lifetime_tlv(120)]
}

/// A frame of the mandatory TLVs, `optional` after them and an End Of
/// LLDPDU TLV.
fn with(optional: &[Vec<u8>]) -> Vec<u8> {
    let mut tlvs = mandatory();
    tlvs.extend_from_slice(optional);
    tlvs.push(tlv(0, &[]));
    frame(&tlvs)
}

/// The neighbour `frame` tells of, present.
fn present(frame: &[u8]) -> Neighbour {
    match read(frame) {
        Ok(Frame {
            heard: Heard::Present(neighbour),
            ..
        }) => neighbour,
        other => panic!("no neighbour present: {other:?}"),
    }
}

/// The switch's key, as its Chassis ID and Port ID TLVs say it.
fn switch_msap() -> Msap {
    Msap {
        chassis: ChassisIdentifier {
            subtype: ChassisSubtype::MacAddress,
            value: SWITCH.to_vec(),
        },
        port: PortIdentifier {
            subtype: PortSubtype::InterfaceName,
            value: b"Ethernet1".to_vec(),
        },
    }
}

/// `value` repeated `length` times.
fn octets(value: u8, length: usize) -> Vec<u8> {
    vec![value; length]
}

/// A Management Address TLV's information: an address string of `family`
/// and `address`, the interface numbered by `numbering` as `interface`,
/// and `object`.
fn management(family: u8, address: &[u8], numbering: u8, interface: u32, object: &[u8]) -> Vec<u8> {
    let mut bytes = vec![u8::try_from(address.len() + 1).unwrap(), family];
    bytes.extend_from_slice(address);
    bytes.push(numbering);
    bytes.extend_from_slice(&interface.to_be_bytes());
    bytes.push(u8::try_from(object.len()).unwrap());
    bytes.extend_from_slice(object);
    bytes
}

/// The number of `subtype` in table 8-2.
fn chassis_number(subtype: ChassisSubtype) -> u8 {
    CHASSIS_SUBTYPES
        .iter()
        .find(|(_, of)| *of == subtype)
        .map(|(number, _)| *number)
        .unwrap()
}

/// The number of `subtype` in table 8-3.
fn port_number(subtype: PortSubtype) -> u8 {
    PORT_SUBTYPES
        .iter()
        .find(|(_, of)| *of == subtype)
        .map(|(number, _)| *number)
        .unwrap()
}

/// The marks of bidirectional text (Unicode Standard Annex #9, "Explicit
/// Directional Formatting Characters" and the implicit marks ALM, LRM and
/// RLM), which no text a frame is read with holds.
const BIDIRECTIONAL_MARKS: [char; 12] = [
    '\u{061c}', '\u{200e}', '\u{200f}', '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}', '\u{202e}',
    '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
];

/// The address of `group`, as clause 7.1 (table 7-1) gives it.
const fn address_of(group: Group) -> [u8; 6] {
    match group {
        Group::NearestBridge => [0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e],
        Group::NearestNonTpmrBridge => [0x01, 0x80, 0xc2, 0x00, 0x00, 0x03],
        Group::NearestCustomerBridge => [0x01, 0x80, 0xc2, 0x00, 0x00, 0x00],
    }
}

/// The key of the neighbour `heard` tells of.
const fn key_of(heard: &Heard) -> &Msap {
    match heard {
        Heard::Present(neighbour) => &neighbour.msap,
        Heard::Leaving(msap) => msap,
    }
}

/// `frame` written by the standard's layout (clauses 7 and 8): the group's
/// address, the source and the ethertype; the mandatory TLVs; each text,
/// the capabilities and every management address; an organisationally
/// specific TLV and a TLV of a reserved type for each counted; and an End
/// Of LLDPDU TLV, where it fits.
fn written(frame: &Frame) -> Vec<u8> {
    let destination = address_of(frame.destination);
    let mut bytes = [&destination[..], &frame.source, &[0x88, 0xcc]].concat();
    let msap = key_of(&frame.heard);
    let chassis = [
        &[chassis_number(msap.chassis.subtype)][..],
        &msap.chassis.value,
    ]
    .concat();
    bytes.extend(tlv(1, &chassis));
    let port = [&[port_number(msap.port.subtype)][..], &msap.port.value].concat();
    bytes.extend(tlv(2, &port));
    match &frame.heard {
        Heard::Leaving(_) => bytes.extend(lifetime_tlv(0)),
        Heard::Present(neighbour) => {
            bytes.extend(lifetime_tlv(neighbour.time_to_live.get()));
            for (kind, text) in [
                (4, &neighbour.port_description),
                (5, &neighbour.system_name),
                (6, &neighbour.system_description),
            ] {
                if let Some(text) = text {
                    bytes.extend(tlv(kind, text.as_bytes()));
                }
            }
            if let Some(capabilities) = neighbour.capabilities {
                let masks = [
                    capabilities.system.to_be_bytes(),
                    capabilities.enabled.to_be_bytes(),
                ];
                bytes.extend(tlv(7, &masks.concat()));
            }
            for address in &neighbour.management_addresses {
                let numbering = match address.numbering {
                    Numbering::Unknown => 1,
                    Numbering::InterfaceIndex => 2,
                    Numbering::SystemPort => 3,
                };
                bytes.extend(tlv(
                    8,
                    &management(
                        address.family,
                        &address.address,
                        numbering,
                        address.interface,
                        &address.object,
                    ),
                ));
            }
            for _ in 0..neighbour.organisational {
                bytes.extend(tlv(127, &[0x00, 0x12, 0x0f, 0x01]));
            }
            for _ in 0..neighbour.unrecognised {
                bytes.extend(tlv(9, &[]));
            }
        }
    }
    if bytes.len() + 2 <= LONGEST {
        bytes.extend(tlv(0, &[]));
    }
    bytes
}

/// What every frame read holds to: the bounds of clause 8.5, every
/// capability enabled one the system has, a key of two identifiers, a
/// leaving neighbour exactly where the Time To Live is 0 -- which the type
/// holds --, and every identifier, address and the key shown.
fn holds(frame: &Frame) {
    let msap = key_of(&frame.heard);
    assert!((1..=255).contains(&msap.chassis.value.len()));
    assert!((1..=255).contains(&msap.port.value.len()));
    assert_ne!(msap.to_string(), "");
    assert_eq!(frame.source[0] & 1, 0);
    if let Heard::Present(neighbour) = &frame.heard {
        for text in [
            &neighbour.port_description,
            &neighbour.system_name,
            &neighbour.system_description,
        ]
        .into_iter()
        .flatten()
        {
            assert!(text.len() <= 255);
            assert!(!text.contains(BIDIRECTIONAL_MARKS), "{text:?}");
        }
        if let Some(capabilities) = neighbour.capabilities {
            assert_eq!(capabilities.enabled & !capabilities.system, 0);
        }
        assert!(neighbour.management_addresses.len() <= MOST_MANAGEMENT_ADDRESSES);
        for address in &neighbour.management_addresses {
            assert!((1..=31).contains(&address.address.len()));
            assert!(address.object.len() <= 128);
            assert_ne!(address.to_string(), "");
        }
    }
}

/// Verifies: REQ-NET-11. Technique: scenario. Oracle: specification.
///
/// A frame as a switch sends it, written octet by octet from clause 8's
/// figures -- a MAC address as its chassis, an interface's name as its
/// port, two minutes to live, its port's description, its name and
/// description, a bridge and a router, an IPv4 management address by its
/// `ifIndex`, IEEE 802.1's port VLAN and IEEE 802.3's MAC/PHY TLVs -- is
/// read whole.
#[test]
fn a_frame_as_a_switch_sends_it_is_read_whole() {
    let bytes = [
        &[0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e][..],
        &[0x00, 0x1c, 0x73, 0xaa, 0xbb, 0xcc],
        &[0x88, 0xcc],
        &[0x02, 0x07, 0x04, 0x00, 0x1c, 0x73, 0xaa, 0xbb, 0xcc],
        &[0x04, 0x0a, 0x05],
        b"Ethernet1",
        &[0x06, 0x02, 0x00, 0x78],
        &[0x08, 0x0e],
        b"uplink to core",
        &[0x0a, 0x11],
        b"leaf1.example.net",
        &[0x0c, 0x23],
        b"Arista Networks EOS version 4.30.1F",
        &[0x0e, 0x04, 0x00, 0x14, 0x00, 0x14],
        &[
            0x10, 0x0c, 0x05, 0x01, 0xc0, 0x00, 0x02, 0x0a, 0x02, 0x00, 0x0f, 0x42, 0x3f, 0x00,
        ],
        &[0xfe, 0x06, 0x00, 0x80, 0xc2, 0x01, 0x00, 0x01],
        &[
            0xfe, 0x09, 0x00, 0x12, 0x0f, 0x01, 0x03, 0x6c, 0x00, 0x00, 0x1e,
        ],
        &[0x00, 0x00],
    ]
    .concat();
    let frame = read(&bytes).unwrap();
    assert_eq!(
        frame,
        Frame {
            destination: Group::NearestBridge,
            source: SWITCH,
            heard: Heard::Present(Neighbour {
                msap: switch_msap(),
                time_to_live: NonZeroU16::new(120).unwrap(),
                port_description: Some("uplink to core".to_owned()),
                system_name: Some("leaf1.example.net".to_owned()),
                system_description: Some("Arista Networks EOS version 4.30.1F".to_owned()),
                capabilities: Some(Capabilities {
                    system: Capabilities::BRIDGE | Capabilities::ROUTER,
                    enabled: Capabilities::BRIDGE | Capabilities::ROUTER,
                }),
                management_addresses: vec![ManagementAddress {
                    family: 1,
                    address: vec![192, 0, 2, 10],
                    numbering: Numbering::InterfaceIndex,
                    interface: 999_999,
                    object: Vec::new(),
                }],
                organisational: 2,
                unrecognised: 0,
            }),
        }
    );
    assert_eq!(
        key_of(&frame.heard).to_string(),
        "port Ethernet1 of chassis 00:1c:73:aa:bb:cc"
    );
}

/// Verifies: REQ-NET-11. Technique: partition. Oracle: specification.
///
/// Each of LLDP's three group addresses (clause 7.1) is named; another
/// reserved group address, the broadcast address and a station's address
/// are refused.
#[test]
fn each_group_address_is_named_and_any_other_destination_refused() {
    let lldpdu = [mandatory().concat(), tlv(0, &[])].concat();
    for (address, group) in [
        (NEAREST_BRIDGE, Group::NearestBridge),
        (NEAREST_NON_TPMR_BRIDGE, Group::NearestNonTpmrBridge),
        (NEAREST_CUSTOMER_BRIDGE, Group::NearestCustomerBridge),
    ] {
        assert_eq!(address_of(group), address);
        let frame = read(&untagged(address, SWITCH, &lldpdu)).unwrap();
        assert_eq!(frame.destination, group);
    }
    for address in [
        [0x01, 0x80, 0xc2, 0x00, 0x00, 0x01],
        [0xff; 6],
        [0x00, 0x1c, 0x73, 0x00, 0x00, 0x0e],
    ] {
        assert_eq!(
            read(&untagged(address, SWITCH, &lldpdu)),
            Err(Error::Destination(address))
        );
    }
    assert_eq!(
        Error::Destination([0xff; 6]).to_string(),
        "an LLDP frame goes to one of LLDP's group addresses, and this one to ff:ff:ff:ff:ff:ff"
    );
}

/// Verifies: REQ-NET-11. Technique: partition. Oracle: specification.
///
/// A frame comes from one station: a source whose group bit is set is
/// refused; a locally administered station's address is read.
#[test]
fn a_source_that_is_a_group_address_is_refused() {
    let lldpdu = [mandatory().concat(), tlv(0, &[])].concat();
    let group = [0x01, 0x00, 0x5e, 0x00, 0x00, 0x01];
    assert_eq!(
        read(&untagged(NEAREST_BRIDGE, group, &lldpdu)),
        Err(Error::Source(group))
    );
    let local = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    let frame = read(&untagged(NEAREST_BRIDGE, local, &lldpdu)).unwrap();
    assert_eq!(frame.source, local);
}

/// Verifies: REQ-NET-11. Technique: partition. Oracle: specification.
///
/// A frame with IEEE 802.1Q's customer tag, a service tag of 802.1ad or of
/// the form before it is refused as tagged, naming the tag's ethertype; a
/// frame of another ethertype is refused naming it.
#[test]
fn a_tagged_frame_and_another_ethertype_are_refused() {
    let lldpdu = [mandatory().concat(), tlv(0, &[])].concat();
    for tag in [0x8100_u16, 0x88a8, 0x9100] {
        let bytes = [
            &NEAREST_BRIDGE[..],
            &SWITCH,
            &tag.to_be_bytes(),
            &[0x00, 0x0a, 0x88, 0xcc],
            &lldpdu,
        ]
        .concat();
        assert_eq!(read(&bytes), Err(Error::Tagged(tag)));
    }
    let bytes = [&NEAREST_BRIDGE[..], &SWITCH, &[0x08, 0x00], &lldpdu].concat();
    assert_eq!(read(&bytes), Err(Error::Ethertype(0x0800)));
    assert_eq!(
        Error::Tagged(0x8100).to_string(),
        "the frame carries a VLAN tag (ethertype 0x8100)"
    );
}

/// Verifies: REQ-NET-11. Technique: boundary. Oracle: specification.
///
/// A frame is read from its header's 14 bytes -- which hold no LLDPDU, so
/// its Chassis ID is missing -- to [`LONGEST`], an LLDPDU of 1500 octets
/// that ends at the frame's end with no End Of LLDPDU TLV; 13 bytes and
/// one more than the longest are refused.
#[test]
fn a_frame_is_read_from_its_header_to_the_longest_length() {
    assert_eq!(read(&[]), Err(Error::Length(0)));
    assert_eq!(read(&frame(&[])[..13]), Err(Error::Length(13)));
    assert_eq!(
        read(&frame(&[])),
        Err(Error::Missing {
            tlv: Tlv::ChassisIdentifier,
            at: 14
        })
    );
    let mut tlvs = mandatory();
    tlvs.push(tlv(127, &octets(0x01, 511)));
    tlvs.push(tlv(127, &octets(0x02, 511)));
    tlvs.push(tlv(127, &octets(0x03, 447)));
    let longest = frame(&tlvs);
    assert_eq!(longest.len(), LONGEST);
    assert_eq!(LONGEST, 1514);
    assert_eq!(present(&longest).organisational, 3);
    let mut longer = longest;
    longer.push(0);
    assert_eq!(read(&longer), Err(Error::Length(1515)));
}

/// Verifies: REQ-NET-11. Technique: boundary, partition. Oracle: specification.
///
/// A Chassis ID and a Port ID hold a subtype of 1 to 7 and an identifier
/// of 1 to 255 octets (clauses 8.5.2 and 8.5.3): none, an empty one, one
/// of 256 octets and the reserved subtypes 0 and 8 are refused, each
/// naming its TLV and where it starts.
#[test]
fn an_identifier_holds_a_subtype_and_one_to_255_octets() {
    let chassis = |information: &[u8]| {
        let mut tlvs = mandatory();
        tlvs[0] = tlv(1, information);
        read(&frame(&tlvs))
    };
    let port = |information: &[u8]| {
        let mut tlvs = mandatory();
        tlvs[1] = tlv(2, information);
        read(&frame(&tlvs))
    };
    for length in [1, 255] {
        let value = octets(b'c', length);
        let frame = chassis(&[&[7][..], &value].concat()).unwrap();
        assert_eq!(key_of(&frame.heard).chassis.value, value);
        let frame = port(&[&[7][..], &value].concat()).unwrap();
        assert_eq!(key_of(&frame.heard).port.value, value);
    }
    let refusal = |tlv, at, why| -> Result<Frame, Error> { Err(Error::Malformed { tlv, at, why }) };
    let chassis_at = |why| refusal(Tlv::ChassisIdentifier, 14, why);
    let port_at = |why| refusal(Tlv::PortIdentifier, 23, why);
    assert_eq!(chassis(&[]), chassis_at("it holds no subtype"));
    assert_eq!(chassis(&[7]), chassis_at("its identifier is empty"));
    let long = [&[7][..], &octets(b'c', 256)].concat();
    assert_eq!(
        chassis(&long),
        chassis_at("its identifier is longer than 255 octets")
    );
    assert_eq!(chassis(&[0, b'c']), chassis_at("its subtype is reserved"));
    assert_eq!(chassis(&[8, b'c']), chassis_at("its subtype is reserved"));
    assert_eq!(port(&[]), port_at("it holds no subtype"));
    assert_eq!(port(&[7]), port_at("its identifier is empty"));
    assert_eq!(
        port(&long),
        port_at("its identifier is longer than 255 octets")
    );
    assert_eq!(port(&[0, b'p']), port_at("its subtype is reserved"));
    assert_eq!(port(&[8, b'p']), port_at("its subtype is reserved"));
    for (number, subtype) in CHASSIS_SUBTYPES {
        let frame = chassis(&[number, 1, 192, 0, 2, 1]).unwrap();
        assert_eq!(key_of(&frame.heard).chassis.subtype, subtype);
    }
    for (number, subtype) in PORT_SUBTYPES {
        let frame = port(&[number, 1, 192, 0, 2, 1]).unwrap();
        assert_eq!(key_of(&frame.heard).port.subtype, subtype);
    }
}

/// Verifies: REQ-NET-11. Technique: partition, boundary. Oracle: specification.
///
/// A network address as an identifier is its IANA family and an address
/// (clauses 8.5.2.3 and 8.5.3.3): IPv4's of 4 octets and IPv6's of 16 are
/// read, of 3 or 17 octets or with no address refused; another family's
/// address is kept as it stands.
#[test]
fn a_network_address_as_identifier_is_of_its_family_s_length() {
    let chassis = |value: &[u8]| {
        let mut tlvs = mandatory();
        tlvs[0] = tlv(1, &[&[5][..], value].concat());
        read(&frame(&tlvs))
    };
    let port = |value: &[u8]| {
        let mut tlvs = mandatory();
        tlvs[1] = tlv(2, &[&[4][..], value].concat());
        read(&frame(&tlvs))
    };
    let ipv6 = [&[2][..], &octets(0x20, 16)].concat();
    for value in [&[1, 192, 0, 2, 1][..], &ipv6, &[3, 0x12], &[3]] {
        assert_eq!(key_of(&chassis(value).unwrap().heard).chassis.value, value);
        assert_eq!(key_of(&port(value).unwrap().heard).port.value, value);
    }
    let ipv6_long = [&[2][..], &octets(0x20, 17)].concat();
    for value in [&[1, 192, 0, 2][..], &[1], &ipv6_long, &ipv6[..16]] {
        let why = "its address is not of its family's length";
        assert_eq!(
            chassis(value),
            Err(Error::Malformed {
                tlv: Tlv::ChassisIdentifier,
                at: 14,
                why
            })
        );
        assert_eq!(
            port(value),
            Err(Error::Malformed {
                tlv: Tlv::PortIdentifier,
                at: 23,
                why
            })
        );
    }
}

/// Verifies: REQ-NET-11. Technique: boundary, partition. Oracle: specification.
///
/// A Time To Live is 2 octets (clause 8.5.4): 1 and 3 are refused; the
/// shortest lifetime and the longest are read as present.
#[test]
fn a_time_to_live_is_two_octets_and_any_lifetime_above_0_is_present() {
    for information in [&[0x78][..], &[0x00, 0x78, 0x00]] {
        let mut tlvs = mandatory();
        tlvs[2] = tlv(3, information);
        assert_eq!(
            read(&frame(&tlvs)),
            Err(Error::Malformed {
                tlv: Tlv::TimeToLive,
                at: 35,
                why: "it is not 2 octets"
            })
        );
    }
    for seconds in [1, u16::MAX] {
        let mut tlvs = mandatory();
        tlvs[2] = lifetime_tlv(seconds);
        assert_eq!(present(&frame(&tlvs)).time_to_live.get(), seconds);
    }
}

/// Verifies: REQ-NET-11. Technique: partition, state-transition. Oracle: specification.
///
/// A Time To Live of 0 is a shutdown LLDPDU (clause 9.2.7.7.1): the
/// neighbour of that key leaves, whether the frame holds only the
/// mandatory TLVs or more; what more it holds is still held to its
/// grammar.
#[test]
fn a_time_to_live_of_0_is_a_neighbour_leaving() {
    let leaving = |optional: &[Vec<u8>]| {
        let mut tlvs = mandatory();
        tlvs[2] = lifetime_tlv(0);
        tlvs.extend_from_slice(optional);
        tlvs.push(tlv(0, &[]));
        read(&frame(&tlvs))
    };
    let frame = leaving(&[]).unwrap();
    assert_eq!(frame.heard, Heard::Leaving(switch_msap()));
    assert_eq!(
        leaving(&[tlv(5, b"leaf1")]).unwrap().heard,
        Heard::Leaving(switch_msap())
    );
    assert_eq!(
        leaving(&[tlv(5, &[0xff])]),
        Err(Error::Malformed {
            tlv: Tlv::SystemName,
            at: FIRST_OPTIONAL,
            why: "its text is not UTF-8"
        })
    );
}

/// Verifies: REQ-NET-11. Technique: partition. Oracle: specification.
///
/// The Chassis ID, Port ID and Time To Live TLVs come first, in that order
/// (clause 8.2): another TLV in the place of each is refused naming both,
/// and a frame that ends -- or holds only zeros -- before one of them is
/// refused naming the one missing.
#[test]
fn the_mandatory_tlvs_come_first_in_their_order() {
    let order = |expected, found, at| -> Result<Frame, Error> {
        Err(Error::Order {
            expected,
            found,
            at,
        })
    };
    assert_eq!(
        read(&frame(&[port_tlv(), chassis_tlv(), lifetime_tlv(1)])),
        order(Tlv::ChassisIdentifier, Tlv::PortIdentifier, 14)
    );
    assert_eq!(
        read(&frame(&[chassis_tlv(), lifetime_tlv(1), port_tlv()])),
        order(Tlv::PortIdentifier, Tlv::TimeToLive, 23)
    );
    assert_eq!(
        read(&frame(&[chassis_tlv(), port_tlv(), tlv(5, b"leaf1")])),
        order(Tlv::TimeToLive, Tlv::SystemName, 35)
    );
    assert_eq!(
        read(&frame(&[tlv(0, &[]), chassis_tlv()])),
        order(Tlv::ChassisIdentifier, Tlv::End, 14)
    );
    let missing = |tlv, at| -> Result<Frame, Error> { Err(Error::Missing { tlv, at }) };
    assert_eq!(
        read(&frame(&[tlv(0, &[])])),
        missing(Tlv::ChassisIdentifier, 14)
    );
    assert_eq!(
        read(&frame(&[chassis_tlv()])),
        missing(Tlv::PortIdentifier, 23)
    );
    assert_eq!(
        read(&frame(&[
            chassis_tlv(),
            port_tlv(),
            tlv(0, &[]),
            octets(0, 20)
        ])),
        missing(Tlv::TimeToLive, 35)
    );
    assert_eq!(
        Error::Order {
            expected: Tlv::TimeToLive,
            found: Tlv::SystemName,
            at: 35
        }
        .to_string(),
        "the System Name TLV at byte 35 stands where the Time To Live TLV must"
    );
}

/// Verifies: REQ-NET-11. Technique: partition. Oracle: specification.
///
/// A TLV that comes once -- each mandatory TLV, the Port Description,
/// System Name, System Description and System Capabilities TLVs (clause
/// 8.2.1) -- is refused where it comes a second time, naming where; the
/// Management Address and organisationally specific TLVs come as often as
/// sent, each kept or counted.
#[test]
fn a_tlv_that_comes_once_is_refused_the_second_time() {
    let second = FIRST_OPTIONAL + 6;
    for (first, again, kind) in [
        (tlv(4, b"a"), tlv(4, b"b"), Tlv::PortDescription),
        (tlv(5, b"a"), tlv(5, b"b"), Tlv::SystemName),
        (tlv(6, b"a"), tlv(6, b"b"), Tlv::SystemDescription),
        (
            tlv(7, &[0, 4, 0, 0]),
            tlv(7, &[0, 0, 0, 0]),
            Tlv::Capabilities,
        ),
    ] {
        let at = FIRST_OPTIONAL + first.len();
        assert_eq!(
            read(&with(&[first, again])),
            Err(Error::Twice { tlv: kind, at })
        );
    }
    for (again, kind) in [
        (tlv(1, &[7, b'c']), Tlv::ChassisIdentifier),
        (tlv(2, &[7, b'p']), Tlv::PortIdentifier),
        (lifetime_tlv(120), Tlv::TimeToLive),
    ] {
        assert_eq!(
            read(&with(&[tlv(5, b"leaf1"), again])),
            Err(Error::Twice {
                tlv: kind,
                at: FIRST_OPTIONAL + 7
            })
        );
    }
    let address = management(1, &[192, 0, 2, 10], 2, 7, &[]);
    let neighbour = present(&with(&[
        tlv(8, &address),
        tlv(127, &[0x00, 0x80, 0xc2, 0x01, 0x00, 0x01]),
        tlv(8, &address),
        tlv(127, &[0x00, 0x80, 0xc2, 0x01, 0x00, 0x01]),
    ]));
    assert_eq!(neighbour.management_addresses.len(), 2);
    assert_eq!(
        neighbour.management_addresses[0],
        neighbour.management_addresses[1]
    );
    assert_eq!(neighbour.organisational, 2);
    assert_eq!(
        Error::Twice {
            tlv: Tlv::SystemName,
            at: second
        }
        .to_string(),
        "the System Name TLV at byte 45 comes a second time"
    );
}

/// Verifies: REQ-NET-11. Technique: boundary. Oracle: specification.
///
/// A TLV is held to the frame by its nine bits of length (clause 8.4): one
/// that claims more than the frame holds is refused naming its type, place
/// and length -- a mandatory TLV as an optional one, a length past 255 as
/// one below --, and a TLV's header of one byte is refused.
#[test]
fn a_tlv_that_runs_past_the_frame_s_end_is_refused() {
    let mut bytes = with(&[]);
    bytes.truncate(FIRST_OPTIONAL);
    let truncated =
        |tlv, at, length| -> Result<Frame, Error> { Err(Error::Truncated { tlv, at, length }) };
    let mut cut = bytes.clone();
    cut.extend([0x0a, 0x10, b'a', b'b', b'c']);
    assert_eq!(read(&cut), truncated(Tlv::SystemName, FIRST_OPTIONAL, 16));
    let mut cut = bytes.clone();
    cut.extend([0x0b, 0x00]);
    cut.extend(octets(b'a', 255));
    assert_eq!(read(&cut), truncated(Tlv::SystemName, FIRST_OPTIONAL, 256));
    let chassis = [
        &NEAREST_BRIDGE[..],
        &SWITCH,
        &[0x88, 0xcc, 0x02, 0x07, 0x04, 0x00],
    ]
    .concat();
    assert_eq!(read(&chassis), truncated(Tlv::ChassisIdentifier, 14, 7));
    let mut cut = bytes;
    cut.push(0x0a);
    assert_eq!(read(&cut), Err(Error::Header { at: FIRST_OPTIONAL }));
}

/// Verifies: REQ-NET-11. Technique: partition. Oracle: specification.
///
/// The End Of LLDPDU TLV is optional in the 2016 edition: an LLDPDU ends
/// at it or where only zeros are left, an odd number of them too; zeros
/// after it are a short frame's padding and are read; any other byte after
/// it is refused naming where, and an End Of LLDPDU TLV that holds
/// information is refused.
#[test]
fn the_lldpdu_ends_at_its_end_tlv_or_where_only_padding_is_left() {
    let without = frame(&mandatory());
    assert_eq!(present(&without).msap, switch_msap());
    let mut padded = with(&[]);
    padded.resize(60, 0);
    assert_eq!(present(&padded).msap, switch_msap());
    let mut odd = without.clone();
    odd.push(0);
    assert_eq!(present(&odd).msap, switch_msap());
    let mut trailing = with(&[]);
    trailing.extend([0x00, 0x00, 0x05]);
    assert_eq!(
        read(&trailing),
        Err(Error::Trailing {
            at: FIRST_OPTIONAL + 4
        })
    );
    let mut trailing = with(&[]);
    trailing.extend(tlv(5, b"leaf1"));
    assert_eq!(
        read(&trailing),
        Err(Error::Trailing {
            at: FIRST_OPTIONAL + 2
        })
    );
    let mut tlvs = mandatory();
    tlvs.push(tlv(0, &[0xaa]));
    assert_eq!(
        read(&frame(&tlvs)),
        Err(Error::Malformed {
            tlv: Tlv::End,
            at: FIRST_OPTIONAL,
            why: "it holds information"
        })
    );
}

/// Verifies: REQ-NET-11. Technique: boundary. Oracle: specification.
///
/// The Port Description, System Name and System Description TLVs hold 0 to
/// 255 octets (clauses 8.5.5 to 8.5.7): empty and 255 octets are read as
/// they stand, 256 refused.
#[test]
fn a_text_holds_0_to_255_octets() {
    for (kind, tlv_type) in [
        (4, Tlv::PortDescription),
        (5, Tlv::SystemName),
        (6, Tlv::SystemDescription),
    ] {
        for length in [0, 255] {
            let neighbour = present(&with(&[tlv(kind, &octets(b't', length))]));
            let text = match tlv_type {
                Tlv::PortDescription => neighbour.port_description,
                Tlv::SystemName => neighbour.system_name,
                _ => neighbour.system_description,
            };
            assert_eq!(text, Some("t".repeat(length)));
        }
        assert_eq!(
            read(&with(&[tlv(kind, &octets(b't', 256))])),
            Err(Error::Malformed {
                tlv: tlv_type,
                at: FIRST_OPTIONAL,
                why: "it is longer than 255 octets"
            })
        );
    }
}

/// Verifies: REQ-NET-11. Technique: partition. Oracle: specification.
///
/// A text is kept where it is UTF-8 (RFC 3411's `SnmpAdminString`) without
/// a control character but a tab and a line's end, and without a mark of
/// bidirectional text: a system's description of several lines and a name
/// beyond ASCII are read; bytes that are no UTF-8, a terminal's escape,
/// the delete, a C1 control, the null and an override of the text's
/// direction are refused.
#[test]
fn a_text_is_kept_only_where_it_shows_what_it_says() {
    let description = "Cisco IOS Software, C2960 Software\r\nCompiled\tby the vendor\n";
    let neighbour = present(&with(&[
        tlv(6, description.as_bytes()),
        tlv(5, "Z\u{fc}rich-\u{4e2d}".as_bytes()),
    ]));
    assert_eq!(neighbour.system_description.as_deref(), Some(description));
    assert_eq!(
        neighbour.system_name.as_deref(),
        Some("Z\u{fc}rich-\u{4e2d}")
    );
    assert_eq!(
        read(&with(&[tlv(5, &[b'a', 0xff])])),
        Err(Error::Malformed {
            tlv: Tlv::SystemName,
            at: FIRST_OPTIONAL,
            why: "its text is not UTF-8"
        })
    );
    for text in [
        "\u{1b}[31mred",
        "a\u{7f}",
        "a\u{85}b",
        "a\u{0}",
        "abc\u{202e}fed",
    ] {
        assert_eq!(
            read(&with(&[tlv(4, text.as_bytes())])),
            Err(Error::Malformed {
                tlv: Tlv::PortDescription,
                at: FIRST_OPTIONAL,
                why: "its text holds a control character or a mark of bidirectional text"
            }),
            "{text:?}"
        );
    }
}

/// Verifies: REQ-NET-11. Technique: boundary, partition. Oracle: specification.
///
/// The System Capabilities TLV is 4 octets, the system's mask and the
/// enabled one (clause 8.5.8): 3 and 5 are refused, a capability enabled
/// that the system has not is refused, none enabled is read, and a bit the
/// standard reserves is kept.
#[test]
fn the_capabilities_are_two_masks_the_enabled_within_the_system_s() {
    for information in [&[0x00, 0x14, 0x00][..], &[0x00, 0x14, 0x00, 0x14, 0x00]] {
        assert_eq!(
            read(&with(&[tlv(7, information)])),
            Err(Error::Malformed {
                tlv: Tlv::Capabilities,
                at: FIRST_OPTIONAL,
                why: "it is not 4 octets"
            })
        );
    }
    assert_eq!(
        read(&with(&[tlv(7, &[0x00, 0x10, 0x00, 0x04])])),
        Err(Error::Malformed {
            tlv: Tlv::Capabilities,
            at: FIRST_OPTIONAL,
            why: "it enables a capability the system does not have"
        })
    );
    let neighbour = present(&with(&[tlv(7, &[0x00, 0x80, 0x00, 0x00])]));
    assert_eq!(
        neighbour.capabilities,
        Some(Capabilities {
            system: Capabilities::STATION,
            enabled: 0
        })
    );
    let neighbour = present(&with(&[tlv(7, &[0x85, 0x00, 0x80, 0x00])]));
    assert_eq!(
        neighbour.capabilities,
        Some(Capabilities {
            system: 0x8000 | Capabilities::CUSTOMER_VLAN | Capabilities::TWO_PORT_RELAY,
            enabled: 0x8000
        })
    );
}

/// Verifies: REQ-NET-11. Technique: boundary. Oracle: specification.
///
/// A Management Address TLV's address string is 2 to 32 octets, its
/// object identifier 0 to 128 (clause 8.5.9): 1 and 33, and 129, are
/// refused; the bounds are read.
#[test]
fn a_management_address_is_held_to_its_fields_bounds() {
    let read_one = |information: &[u8]| read(&with(&[tlv(8, information)]));
    let refusal = |why| -> Result<Frame, Error> {
        Err(Error::Malformed {
            tlv: Tlv::ManagementAddress,
            at: FIRST_OPTIONAL,
            why,
        })
    };
    for (address, object) in [
        (vec![0x0a], Vec::new()),
        (octets(0x0b, 31), octets(0x2b, 128)),
    ] {
        let neighbour = present(&with(&[tlv(8, &management(3, &address, 1, 0, &object))]));
        assert_eq!(
            neighbour.management_addresses,
            [ManagementAddress {
                family: 3,
                address,
                numbering: Numbering::Unknown,
                interface: 0,
                object,
            }]
        );
    }
    let bounds = "its address string is not 2 to 32 octets";
    assert_eq!(read_one(&management(3, &[], 1, 0, &[])), refusal(bounds));
    assert_eq!(
        read_one(&management(3, &octets(0x0b, 32), 1, 0, &[])),
        refusal(bounds)
    );
    assert_eq!(
        read_one(&management(3, &[0x0a], 1, 0, &octets(0x2b, 129))),
        refusal("its object identifier is longer than 128 octets")
    );
}

/// Verifies: REQ-NET-11. Technique: partition. Oracle: specification.
///
/// A Management Address TLV's fields fill its length exactly, its
/// interface is numbered by one of the three ways of clause 8.5.9.5, and
/// an IPv4 or IPv6 address is of its family's length: a TLV that is
/// empty, ends inside a field or holds more than its fields, a numbering
/// of 0 or 4 and an IPv4 address of 3 octets are refused.
#[test]
fn a_management_address_s_fields_fill_its_length() {
    let read_one = |information: &[u8]| read(&with(&[tlv(8, information)]));
    let refusal = |why| -> Result<Frame, Error> {
        Err(Error::Malformed {
            tlv: Tlv::ManagementAddress,
            at: FIRST_OPTIONAL,
            why,
        })
    };
    let unfilled = "its fields do not fill its length";
    let whole = management(1, &[192, 0, 2, 10], 3, 4, &[0x2b, 0x06]);
    assert_eq!(read_one(&[]), refusal(unfilled));
    for length in [1, 5, 6, 10, 11, 12] {
        assert_eq!(read_one(&whole[..length]), refusal(unfilled), "{length}");
    }
    assert_eq!(read_one(&[&whole[..], &[0]].concat()), refusal(unfilled));
    for (number, numbering) in [
        (1, Numbering::Unknown),
        (2, Numbering::InterfaceIndex),
        (3, Numbering::SystemPort),
    ] {
        let neighbour = present(&with(&[tlv(
            8,
            &management(1, &[192, 0, 2, 10], number, 4, &[]),
        )]));
        assert_eq!(neighbour.management_addresses[0].numbering, numbering);
    }
    for number in [0, 4] {
        assert_eq!(
            read_one(&management(1, &[192, 0, 2, 10], number, 4, &[])),
            refusal("its interface numbering is not 1 to 3")
        );
    }
    assert_eq!(
        read_one(&management(1, &[192, 0, 2], 2, 4, &[])),
        refusal("its address is not of its family's length")
    );
    let neighbour = present(&with(&[tlv(8, &whole)]));
    assert_eq!(neighbour.management_addresses[0].interface, 4);
    assert_eq!(neighbour.management_addresses[0].object, [0x2b, 0x06]);
}

/// Verifies: REQ-NET-11. Technique: boundary. Oracle: specification.
///
/// As many Management Address TLVs as the longest LLDPDU holds -- each of
/// the shortest 11 octets beside the shortest mandatory TLVs -- are kept in
/// the order sent.
#[test]
fn as_many_management_addresses_as_the_longest_lldpdu_holds_are_kept() {
    let mut tlvs = vec![tlv(1, &[7, b'c']), tlv(2, &[7, b'p']), lifetime_tlv(9)];
    for number in 0..MOST_MANAGEMENT_ADDRESSES {
        let interface = u32::try_from(number).unwrap();
        tlvs.push(tlv(8, &management(3, &[0x0a], 2, interface, &[])));
    }
    tlvs.push(tlv(0, &[]));
    let bytes = frame(&tlvs);
    assert!(bytes.len() <= LONGEST);
    assert!(bytes.len() + 11 > LONGEST);
    let neighbour = present(&bytes);
    let interfaces: Vec<u32> = neighbour
        .management_addresses
        .iter()
        .map(|address| address.interface)
        .collect();
    let sent: Vec<u32> = (0..u32::try_from(MOST_MANAGEMENT_ADDRESSES).unwrap()).collect();
    assert_eq!(interfaces, sent);
}

/// Verifies: REQ-NET-11. Technique: boundary, partition. Oracle: specification.
///
/// A TLV of a reserved type, 9 to 126, is counted as unrecognised and
/// passed over by its length (clause 9.2.7.7), empty or of 511 octets; an
/// organisationally specific TLV holds an organisation's identifier and a
/// subtype (clause 8.6): 3 octets are refused, 4 and 511 counted.
#[test]
fn reserved_and_organisational_tlvs_are_counted_by_their_grammar() {
    let neighbour = present(&with(&[
        tlv(9, &[]),
        tlv(126, &octets(0x55, 511)),
        tlv(127, &[0x00, 0x12, 0x0f, 0x01]),
        tlv(127, &octets(0x66, 511)),
    ]));
    assert_eq!(neighbour.unrecognised, 2);
    assert_eq!(neighbour.organisational, 2);
    assert_eq!(
        read(&with(&[tlv(127, &[0x00, 0x12, 0x0f])])),
        Err(Error::Malformed {
            tlv: Tlv::Organisational,
            at: FIRST_OPTIONAL,
            why: "it holds no organisation's identifier and subtype"
        })
    );
    assert_eq!(Tlv::Reserved(42).to_string(), "TLV of the reserved type 42");
}

/// Verifies: REQ-NET-11. Technique: partition. Oracle: specification.
///
/// An identifier is shown by its subtype: a MAC address as six pairs
/// apart by colons, a network address as IPv4 or IPv6 writes it, a name as
/// its text; a value that does not fit its subtype's form, and an agent's
/// circuit identifier, in hexadecimal. A management address is shown by
/// its family alike.
#[test]
fn an_identifier_is_shown_as_its_subtype_writes_it() {
    let chassis = |subtype, value: &[u8]| {
        ChassisIdentifier {
            subtype,
            value: value.to_vec(),
        }
        .to_string()
    };
    let port = |subtype, value: &[u8]| {
        PortIdentifier {
            subtype,
            value: value.to_vec(),
        }
        .to_string()
    };
    assert_eq!(
        chassis(ChassisSubtype::MacAddress, &SWITCH),
        "00:1c:73:aa:bb:cc"
    );
    assert_eq!(
        chassis(ChassisSubtype::MacAddress, &[1; 8]),
        "0101010101010101"
    );
    assert_eq!(
        chassis(ChassisSubtype::NetworkAddress, &[1, 192, 0, 2, 1]),
        "192.0.2.1"
    );
    let ipv6 = [&[2][..], &[0x20, 0x01, 0x0d, 0xb8], &[0; 11], &[1]].concat();
    assert_eq!(
        chassis(ChassisSubtype::NetworkAddress, &ipv6),
        "2001:db8::1"
    );
    assert_eq!(chassis(ChassisSubtype::NetworkAddress, &[3, 0x78]), "0378");
    assert_eq!(
        chassis(ChassisSubtype::LocallyAssigned, b"rack 4"),
        "rack 4"
    );
    assert_eq!(
        chassis(ChassisSubtype::ChassisComponent, b"\x01ab"),
        "016162"
    );
    assert_eq!(
        chassis(ChassisSubtype::InterfaceName, b"e\nth0"),
        "650a746830"
    );
    assert_eq!(port(PortSubtype::InterfaceName, b"eth0"), "eth0");
    assert_eq!(port(PortSubtype::InterfaceAlias, &[0xff]), "ff");
    assert_eq!(port(PortSubtype::AgentCircuitIdentifier, b"abc"), "616263");
    assert_eq!(
        port(PortSubtype::MacAddress, &[0x02, 0, 0, 0, 0, 0x01]),
        "02:00:00:00:00:01"
    );
    assert_eq!(
        port(PortSubtype::NetworkAddress, &[1, 10, 0, 0, 1]),
        "10.0.0.1"
    );
    let address = |family, address: &[u8]| {
        ManagementAddress {
            family,
            address: address.to_vec(),
            numbering: Numbering::Unknown,
            interface: 0,
            object: Vec::new(),
        }
        .to_string()
    };
    assert_eq!(address(1, &[192, 0, 2, 10]), "192.0.2.10");
    assert_eq!(address(2, &ipv6[1..]), "2001:db8::1");
    assert_eq!(address(6, &SWITCH), "00:1c:73:aa:bb:cc");
    assert_eq!(address(16, &[0xab, 0xcd]), "abcd");
}

/// The three group addresses.
fn group() -> impl Strategy<Value = Group> {
    prop_oneof![
        Just(Group::NearestBridge),
        Just(Group::NearestNonTpmrBridge),
        Just(Group::NearestCustomerBridge),
    ]
}

/// A station's address: its group bit clear.
fn station() -> impl Strategy<Value = [u8; 6]> {
    any::<[u8; 6]>().prop_map(|mut address| {
        address[0] &= 0xfe;
        address
    })
}

/// A network address as an identifier holds it: an IANA family and an
/// address of the family's length for IPv4 and IPv6, any length for
/// another family.
fn network_value() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        any::<[u8; 4]>().prop_map(|address| [&[1][..], &address].concat()),
        any::<[u8; 16]>().prop_map(|address| [&[2][..], &address].concat()),
        (3..=255_u8, vec(any::<u8>(), 0..=32)).prop_map(|(family, address)| [
            &[family][..],
            &address
        ]
        .concat()),
    ]
}

/// An identifier's value for a subtype that is no network address: 1 to
/// 64 octets, or the longest.
fn identifier_value() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![vec(any::<u8>(), 1..=64), vec(any::<u8>(), 255..=255)]
}

/// A key of any subtypes.
fn msap() -> impl Strategy<Value = Msap> {
    let chassis = (0..CHASSIS_SUBTYPES.len()).prop_flat_map(|index| {
        let subtype = CHASSIS_SUBTYPES[index].1;
        let value = if subtype == ChassisSubtype::NetworkAddress {
            network_value().boxed()
        } else {
            identifier_value().boxed()
        };
        value.prop_map(move |value| ChassisIdentifier { subtype, value })
    });
    let port = (0..PORT_SUBTYPES.len()).prop_flat_map(|index| {
        let subtype = PORT_SUBTYPES[index].1;
        let value = if subtype == PortSubtype::NetworkAddress {
            network_value().boxed()
        } else {
            identifier_value().boxed()
        };
        value.prop_map(move |value| PortIdentifier { subtype, value })
    });
    (chassis, port).prop_map(|(chassis, port)| Msap { chassis, port })
}

/// A text the policy keeps: printable ASCII, tabs, line ends and letters
/// beyond ASCII, of none to 40 characters or of the longest, 255 bytes.
fn text() -> impl Strategy<Value = Option<String>> {
    proptest::option::of(prop_oneof![
        "[ -~\t\r\n\u{e0}-\u{ff}\u{4e00}-\u{4e20}]{0,40}",
        "[ -~]{255}",
    ])
}

/// A management address of IPv4, IPv6 or another family.
fn management_address() -> impl Strategy<Value = ManagementAddress> {
    let numbering = prop_oneof![
        Just(Numbering::Unknown),
        Just(Numbering::InterfaceIndex),
        Just(Numbering::SystemPort),
    ];
    let string = prop_oneof![
        any::<[u8; 4]>().prop_map(|address| (1, address.to_vec())),
        any::<[u8; 16]>().prop_map(|address| (2, address.to_vec())),
        (3..=255_u8, vec(any::<u8>(), 1..=31)),
    ];
    (string, numbering, any::<u32>(), vec(any::<u8>(), 0..=24)).prop_map(
        |((family, address), numbering, interface, object)| ManagementAddress {
            family,
            address,
            numbering,
            interface,
            object,
        },
    )
}

/// A neighbour present, of any optional TLVs.
fn neighbour() -> impl Strategy<Value = Neighbour> {
    let capabilities =
        proptest::option::of(
            any::<(u16, u16)>().prop_map(|(system, enabled)| Capabilities {
                system,
                enabled: enabled & system,
            }),
        );
    (
        msap(),
        1..=u16::MAX,
        (text(), text(), text()),
        capabilities,
        vec(management_address(), 0..=4),
        0..=4_usize,
        0..=4_usize,
    )
        .prop_map(
            |(
                msap,
                seconds,
                (port_description, system_name, system_description),
                capabilities,
                management_addresses,
                organisational,
                unrecognised,
            )| Neighbour {
                msap,
                time_to_live: NonZeroU16::new(seconds).unwrap(),
                port_description,
                system_name,
                system_description,
                capabilities,
                management_addresses,
                organisational,
                unrecognised,
            },
        )
}

/// A frame of a neighbour present or leaving.
fn any_frame() -> impl Strategy<Value = Frame> {
    let heard = prop_oneof![
        neighbour().prop_map(Heard::Present),
        msap().prop_map(Heard::Leaving),
    ];
    (group(), station(), heard).prop_map(|(destination, source, heard)| Frame {
        destination,
        source,
        heard,
    })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-NET-11. Technique: property. Oracle: invariant.
    ///
    /// Any bytes, bare or after an LLDP frame's header, are read or
    /// refused, never a panic; a frame read keeps the bounds of clause 8.5
    /// and is written by the standard's layout as a frame that reads back
    /// the same.
    #[test]
    fn any_bytes_are_read_or_refused_and_what_reads_holds_its_bounds(
        destination in group(),
        lldpdu in vec(any::<u8>(), 0..1600),
        bare in vec(any::<u8>(), 0..64),
    ) {
        let _ = read(&bare);
        let bytes = untagged(address_of(destination), SWITCH, &lldpdu);
        if let Ok(frame) = read(&bytes) {
            holds(&frame);
            prop_assert_eq!(read(&written(&frame)), Ok(frame));
        }
    }

    /// Verifies: REQ-NET-11. Technique: property, metamorphic. Oracle: relation.
    ///
    /// Every frame the standard's layout writes, of any neighbour present
    /// or leaving, is read as the frame it was written from, padded to
    /// Ethernet's shortest frame or not.
    #[test]
    fn every_frame_the_standard_s_layout_writes_is_read_as_itself(frame in any_frame()) {
        let mut bytes = written(&frame);
        prop_assert_eq!(read(&bytes), Ok(frame.clone()));
        if bytes.len() < 60 {
            bytes.resize(60, 0);
            prop_assert_eq!(read(&bytes), Ok(frame));
        }
    }

    /// Verifies: REQ-NET-810. Technique: property, round trip. Oracle:
    /// relation.
    ///
    /// Every neighbour the engine's reader makes of a frame, present or
    /// leaving -- texts of none to 255 bytes among them --, told by the
    /// engine's interface, is read by the reconciler's reader of its
    /// replies as the one fact it is, its texts and its time to live as
    /// the frame said them: nothing the engine tells breaks the
    /// interface.
    #[test]
    fn every_neighbour_the_engine_reads_is_read_back_from_its_reply(frame in any_frame()) {
        let heard = read(&written(&frame)).expect("a frame the layout writes").heard;
        let change = match &heard {
            Heard::Present(present) => Change::Present(present.clone()),
            Heard::Leaving(msap) => Change::Gone(msap.clone()),
        };
        let told = reply::read(&interface::facts(&[change]));
        match (&heard, told.as_deref()) {
            (Heard::Present(present), Ok([Told::Present(neighbour)])) => {
                prop_assert_eq!(&neighbour.port_description, &present.port_description);
                prop_assert_eq!(&neighbour.system_name, &present.system_name);
                prop_assert_eq!(&neighbour.system_description, &present.system_description);
                prop_assert_eq!(neighbour.time_to_live, present.time_to_live.get());
                prop_assert_eq!(
                    neighbour.management_addresses.len(),
                    present.management_addresses.len()
                );
            }
            (Heard::Leaving(_), Ok([Told::Gone(_)])) => {}
            (heard, told) => prop_assert!(false, "{heard:?} read back as {told:?}"),
        }
    }

    /// Verifies: REQ-NET-11. Technique: property, metamorphic. Oracle: relation.
    ///
    /// A frame the standard's layout writes, one of its bytes changed, is
    /// read or refused, never a panic; where it reads, it keeps its bounds
    /// and is written as a frame that reads back the same.
    #[test]
    fn a_frame_with_one_byte_changed_reads_back_the_same_where_it_reads(
        frame in any_frame(),
        place in any::<usize>(),
        byte in any::<u8>(),
    ) {
        let mut bytes = written(&frame);
        let place = place % bytes.len();
        bytes[place] = byte;
        if let Ok(changed) = read(&bytes) {
            holds(&changed);
            prop_assert_eq!(read(&written(&changed)), Ok(changed));
        }
    }
}

/// Verifies: REQ-NET-11. Technique: exhaustive. Oracle: specification.
#[test]
fn every_tlv_is_named_as_the_standard_names_it() {
    for (tlv, name) in [
        (Tlv::End, "End Of LLDPDU TLV"),
        (Tlv::ChassisIdentifier, "Chassis ID TLV"),
        (Tlv::PortIdentifier, "Port ID TLV"),
        (Tlv::TimeToLive, "Time To Live TLV"),
        (Tlv::PortDescription, "Port Description TLV"),
        (Tlv::SystemName, "System Name TLV"),
        (Tlv::SystemDescription, "System Description TLV"),
        (Tlv::Capabilities, "System Capabilities TLV"),
        (Tlv::ManagementAddress, "Management Address TLV"),
        (Tlv::Reserved(9), "TLV of the reserved type 9"),
        (Tlv::Organisational, "organisationally specific TLV"),
    ] {
        assert_eq!(tlv.to_string(), name);
    }
}
