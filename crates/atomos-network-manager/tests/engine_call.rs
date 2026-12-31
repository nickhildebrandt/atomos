// SPDX-License-Identifier: Apache-2.0

//! The engine's call and replies (`de.ts13.atomos.NetworkManager.Engine`):
//! the reconciler's `Serve` read back as it was written, every way a call
//! could ask what an engine cannot serve refused, the facts written as the
//! interface describes them; its slots by their words and numbers; and the
//! list it confines itself with, read and restricted to its connection and
//! journal.

mod common;

use std::num::NonZeroU16;
use std::time::Duration;

use atomos_json::{Map, Value, json};
use atomos_network_manager::engine::confinement::{allow_list, restrictions};
use atomos_network_manager::engine::interface::{
    DEFINITION, Line, REFUSED, SERVE, Serve, facts, read_serve, refused, serve_call, told,
};
use atomos_network_manager::engine::lldp::{
    Capabilities, ChassisIdentifier, ChassisSubtype, ManagementAddress, Msap, Neighbour, Numbering,
    PortIdentifier, PortSubtype,
};
use atomos_network_manager::engine::neighbours::Change;
use atomos_network_manager::engine::serve;
use atomos_network_manager::engine::slot::{CONNECTION, FIRST, Slot, UnknownSlot};
use atomos_network_plan::Authentication;
use atomos_network_pppoe::{Established, Fact, LeftBehind};
use atomos_pppoe::session::Id;
use atomos_syscall::seccomp::{Argument, SystemCall};
use atomos_varlink::message::Call;
use atomos_varlink::service::Failure;

use common::name;

/// A call of `method` with `parameters`, wanting more.
fn streaming_call(method: &str, parameters: Value) -> Call {
    let Value::Object(parameters) = parameters else {
        panic!("parameters are an object");
    };
    Call {
        more: true,
        ..Call::new(method, parameters)
    }
}

/// Verifies: REQ-NET-10. Technique: partition. Oracle: relation.
#[test]
fn the_reconciler_s_call_reads_back_as_it_was_written() {
    let written = serve_call(&name("eth0"), &[Slot::Neighbours], None);
    assert_eq!(
        read_serve(&written, 1),
        Ok(Serve {
            link: name("eth0"),
            slots: vec![Slot::Neighbours],
            line: None,
        })
    );
    for line in [bare_line(), full_line()] {
        let slots = [
            Slot::Neighbours,
            Slot::Discovery,
            Slot::Session,
            Slot::Unit,
            Slot::Secret,
        ];
        let written = serve_call(&name("eth0"), &slots, Some(&line));
        assert_eq!(
            read_serve(&written, 5),
            Ok(Serve {
                link: name("eth0"),
                slots: slots.to_vec(),
                line: Some(line),
            })
        );
    }
}

/// A line with nothing kept of it.
fn bare_line() -> Line {
    Line {
        network: name("uplink"),
        hardware: [0x52, 0x54, 0, 0, 3, 1],
        account: "atomos@provider".to_owned(),
        authentication: Authentication::Chap,
        larger_payload: false,
        preferred: None,
        resumed: None,
        left_behind: None,
    }
}

/// A line with everything the reconciler keeps of it.
fn full_line() -> Line {
    Line {
        authentication: Authentication::ChapAndPap,
        larger_payload: true,
        preferred: Some([0x52, 0x54, 0, 0, 0x0f, 1]),
        resumed: Some(Established {
            session: Id::fixed::<0x42>(),
            concentrator: [0x52, 0x54, 0, 0, 0x0f, 1],
            name: "BNG-1".to_owned(),
            larger_payload: true,
            round_trip: Duration::ZERO,
        }),
        left_behind: Some(LeftBehind {
            session: Id::fixed::<0x41>(),
            concentrator: [0x52, 0x54, 0, 0, 0x0f, 2],
        }),
        ..bare_line()
    }
}

/// The slots of a line, as a call names them.
fn line_slots() -> Value {
    json!(["discovery", "session", "unit", "secret"])
}

/// The call of [`full_line`] with its `field` written as `value`, or left
/// out where `value` is null.
fn line(field: &str, value: Value) -> Call {
    let Value::Object(mut written) =
        serve_call(&name("eth0"), &Slot::LINE, Some(&full_line())).parameters["line"].clone()
    else {
        panic!("a line is an object");
    };
    if value.is_null() {
        written.remove(field);
    } else {
        written.insert(field.to_owned(), value);
    }
    streaming_call(
        SERVE,
        json!({ "link": "eth0", "slots": line_slots(), "line": Value::Object(written) }),
    )
}

/// A call refused for its parameter `parameter`.
fn invalid_parameter<T>(parameter: &str) -> Result<T, Failure> {
    Err(Failure::InvalidParameter(parameter.to_owned()))
}

/// Verifies: REQ-NET-10. Technique: partition. Oracle: specification
/// (decision 0145; RFC 2516 section 4).
#[test]
fn a_line_the_engine_cannot_dial_is_refused_naming_why() {
    let slots = line_slots();
    for (what, asked, expected) in [
        (
            "no network",
            line("network", Value::Null),
            invalid_parameter("line"),
        ),
        (
            "a field not taken",
            line("service", json!("")),
            invalid_parameter("line"),
        ),
        (
            "a network of no name",
            line("network", json!("")),
            invalid_parameter("line.network"),
        ),
        (
            "a short address",
            line("hardware", json!("52540000")),
            invalid_parameter("line.hardware"),
        ),
        (
            "an address in capitals",
            line("hardware", json!("52540000030A")),
            invalid_parameter("line.hardware"),
        ),
        (
            "an account past PAP's",
            line("account", json!("a".repeat(256))),
            invalid_parameter("line.account"),
        ),
        (
            "MS-CHAPv2",
            line("authentication", json!("ms_chap_v2")),
            invalid_parameter("line.authentication"),
        ),
        (
            "a flag not a flag",
            line("largerPayload", json!("yes")),
            invalid_parameter("line.largerPayload"),
        ),
        (
            "a preferred address too long",
            line("preferred", json!("525400000f0101")),
            invalid_parameter("line.preferred"),
        ),
        (
            "a session resumed that RFC 2516 reserves",
            line(
                "resumed",
                json!({ "session": 0, "concentrator": "525400000f01", "name": "", "largerPayload": false, "roundTrip": 1 }),
            ),
            invalid_parameter("line.resumed"),
        ),
        (
            "a session left behind that RFC 2516 reserves",
            line(
                "leftBehind",
                json!({ "session": 65535, "concentrator": "525400000f01" }),
            ),
            invalid_parameter("line.leftBehind"),
        ),
        (
            "a session left behind with more",
            line(
                "leftBehind",
                json!({ "session": 7, "concentrator": "525400000f01", "name": "" }),
            ),
            invalid_parameter("line.leftBehind"),
        ),
        (
            "a session left behind not an object",
            line("leftBehind", json!(7)),
            invalid_parameter("line.leftBehind"),
        ),
        (
            "a line not an object",
            streaming_call(
                SERVE,
                json!({ "link": "eth0", "slots": slots.clone(), "line": 1 }),
            ),
            invalid_parameter("line"),
        ),
        (
            "a line's slots without a line",
            streaming_call(SERVE, json!({ "link": "eth0", "slots": slots.clone() })),
            invalid_parameter("line"),
        ),
    ] {
        assert_eq!(read_serve(&asked, 4), expected, "{what}");
    }
}

/// Verifies: REQ-NET-10, REQ-VAULT-138. Technique: partition. Oracle:
/// specification (decision 0145, as amended 2026-12-30; decision 0032, as
/// amended 2026-12-31: the line's password at the slot `secret`).
///
/// A line comes with its four slots, and its four slots with a line.
#[test]
fn a_line_without_its_four_slots_is_refused() {
    let without_unit = serve_call(
        &name("eth0"),
        &[Slot::Discovery, Slot::Session],
        Some(&full_line()),
    );
    assert_eq!(
        read_serve(&without_unit, 2),
        invalid_parameter("line"),
        "a line without its unit"
    );
    let without_secret = serve_call(
        &name("eth0"),
        &[Slot::Discovery, Slot::Session, Slot::Unit],
        Some(&full_line()),
    );
    assert_eq!(
        read_serve(&without_secret, 3),
        invalid_parameter("line"),
        "a line without its password"
    );
    let without_slots = serve_call(&name("eth0"), &[Slot::Neighbours], Some(&full_line()));
    assert_eq!(
        read_serve(&without_slots, 1),
        invalid_parameter("line"),
        "a line without its slots"
    );
}

/// Verifies: REQ-NET-11. Technique: partition. Oracle: specification.
#[test]
fn a_line_s_facts_follow_the_neighbours_in_a_reply() {
    let reply = told(&[Change::Gone(full().msap)], &[Fact::Withdrawn]);
    assert!(reply.continues);
    let facts = &reply.parameters["facts"];
    assert!(facts[0].get("neighbourGone").is_some());
    assert_eq!(facts[1], json!({ "line": { "withdrawn": {} } }));
}

/// Verifies: REQ-NET-10. Technique: partition. Oracle: specification.
#[test]
fn a_call_an_engine_cannot_serve_is_refused_naming_why() {
    for (what, asked, handed, expected) in unservable() {
        assert_eq!(read_serve(&asked, handed), expected, "{what}");
    }
}

/// Every way a call asks what an engine cannot serve: what it is, the call,
/// how many descriptors came beside it, and the refusal.
fn unservable() -> Vec<(&'static str, Call, usize, Result<Serve, Failure>)> {
    let invalid = |parameter: &str| Err(Failure::InvalidParameter(parameter.to_owned()));
    let good = json!({ "link": "eth0", "slots": ["neighbours"] });
    vec![
        (
            "another method",
            streaming_call("org.varlink.service.GetInfo", json!({})),
            1,
            Err(Failure::MethodNotFound(
                "org.varlink.service.GetInfo".to_owned(),
            )),
        ),
        (
            "no stream wanted",
            Call {
                more: false,
                ..streaming_call(SERVE, good.clone())
            },
            1,
            invalid("more"),
        ),
        (
            "oneway",
            Call {
                oneway: true,
                ..streaming_call(SERVE, good.clone())
            },
            1,
            invalid("more"),
        ),
        (
            "upgrade",
            Call {
                upgrade: true,
                ..streaming_call(SERVE, good.clone())
            },
            1,
            invalid("more"),
        ),
        (
            "a parameter not taken",
            streaming_call(
                SERVE,
                json!({ "link": "eth0", "slots": ["neighbours"], "send": true }),
            ),
            1,
            invalid("send"),
        ),
        (
            "no link",
            streaming_call(SERVE, json!({ "slots": ["neighbours"] })),
            1,
            invalid("link"),
        ),
        (
            "a link of no name",
            streaming_call(SERVE, json!({ "link": "", "slots": ["neighbours"] })),
            1,
            invalid("link"),
        ),
        (
            "a link not text",
            streaming_call(SERVE, json!({ "link": 7, "slots": ["neighbours"] })),
            1,
            invalid("link"),
        ),
    ]
    .into_iter()
    .chain(unservable_slots())
    .collect()
}

/// The ways of [`unservable`] its slots ask.
fn unservable_slots() -> Vec<(&'static str, Call, usize, Result<Serve, Failure>)> {
    let invalid = |parameter: &str| Err(Failure::InvalidParameter(parameter.to_owned()));
    let good = json!({ "link": "eth0", "slots": ["neighbours"] });
    vec![
        (
            "no slots",
            streaming_call(SERVE, json!({ "link": "eth0" })),
            1,
            invalid("slots"),
        ),
        (
            "slots not a list",
            streaming_call(SERVE, json!({ "link": "eth0", "slots": "neighbours" })),
            1,
            invalid("slots"),
        ),
        (
            "an empty list",
            streaming_call(SERVE, json!({ "link": "eth0", "slots": [] })),
            0,
            invalid("slots"),
        ),
        (
            "a word no slot has",
            streaming_call(SERVE, json!({ "link": "eth0", "slots": ["dhcp"] })),
            1,
            invalid("slots"),
        ),
        (
            "a slot not text",
            streaming_call(SERVE, json!({ "link": "eth0", "slots": [16] })),
            1,
            invalid("slots"),
        ),
        (
            "a slot named twice",
            streaming_call(
                SERVE,
                json!({ "link": "eth0", "slots": ["neighbours", "neighbours"] }),
            ),
            2,
            invalid("slots"),
        ),
        (
            "a slot without its socket",
            streaming_call(SERVE, good.clone()),
            0,
            invalid("slots"),
        ),
        (
            "a socket without its slot",
            streaming_call(SERVE, good),
            2,
            invalid("slots"),
        ),
    ]
}

/// The neighbour every field of whose is told.
fn full() -> Neighbour {
    Neighbour {
        msap: Msap {
            chassis: ChassisIdentifier {
                subtype: ChassisSubtype::MacAddress,
                value: vec![0x00, 0x1c, 0x73, 0xaa, 0xbb, 0xcc],
            },
            port: PortIdentifier {
                subtype: PortSubtype::InterfaceName,
                value: b"Ethernet1".to_vec(),
            },
        },
        time_to_live: NonZeroU16::new(120).unwrap(),
        port_description: Some("uplink".to_owned()),
        system_name: Some("switch".to_owned()),
        system_description: Some("a switch".to_owned()),
        capabilities: Some(Capabilities {
            system: Capabilities::BRIDGE | Capabilities::ROUTER | Capabilities::TWO_PORT_RELAY,
            enabled: Capabilities::BRIDGE | Capabilities::TWO_PORT_RELAY,
        }),
        management_addresses: vec![ManagementAddress {
            family: 1,
            address: vec![192, 0, 2, 7],
            numbering: Numbering::InterfaceIndex,
            interface: 3,
            object: Vec::new(),
        }],
        organisational: 2,
        unrecognised: 1,
    }
}

/// Verifies: REQ-NET-11. Technique: partition. Oracle: specification.
#[test]
fn the_facts_are_written_as_the_interface_describes_them() {
    let bare = Neighbour {
        port_description: None,
        system_name: None,
        system_description: None,
        capabilities: None,
        management_addresses: Vec::new(),
        ..full()
    };
    let reply = facts(&[
        Change::Present(full()),
        Change::Present(bare.clone()),
        Change::Gone(bare.msap),
    ]);
    assert!(reply.continues, "more facts follow");
    assert_eq!(reply.error, None);
    let key = json!({
        "chassisSubtype": "macAddress",
        "chassisIdentifier": "001c73aabbcc",
        "portSubtype": "interfaceName",
        "portIdentifier": "45746865726e657431",
    });
    let mut present = key.clone();
    present["chassis"] = json!("00:1c:73:aa:bb:cc");
    present["port"] = json!("Ethernet1");
    present["timeToLive"] = json!(120);
    present["managementAddresses"] = json!([]);
    assert_eq!(
        Value::Object(reply.parameters),
        json!({ "facts": [
            { "neighbour": {
                "chassisSubtype": "macAddress",
                "chassisIdentifier": "001c73aabbcc",
                "portSubtype": "interfaceName",
                "portIdentifier": "45746865726e657431",
                "chassis": "00:1c:73:aa:bb:cc",
                "port": "Ethernet1",
                "timeToLive": 120,
                "portDescription": "uplink",
                "systemName": "switch",
                "systemDescription": "a switch",
                "capabilities": ["bridge", "twoPortRelay"],
                "managementAddresses": ["192.0.2.7"],
            } },
            { "neighbour": present },
            { "neighbourGone": key },
        ] })
    );
    assert_eq!(
        Value::Object(facts(&[]).parameters),
        json!({ "facts": [] }),
        "the first reply tells nothing yet"
    );
}

/// The key of the neighbour on `port` of `chassis`.
fn identified_by(chassis: (ChassisSubtype, &[u8]), port: (PortSubtype, &[u8])) -> Msap {
    Msap {
        chassis: ChassisIdentifier {
            subtype: chassis.0,
            value: chassis.1.to_vec(),
        },
        port: PortIdentifier {
            subtype: port.0,
            value: port.1.to_vec(),
        },
    }
}

/// Verifies: REQ-NET-11. Technique: partition. Oracle: specification.
///
/// Two neighbours whose identifiers are shown alike are told apart by
/// their keys (IEEE 802.1AB-2016 clause 6.5: an identifier is its subtype
/// and its octets): a MAC address and a locally assigned text that reads as
/// it; an agent circuit's identifier, shown in hexadecimal, and a text of
/// its digits; a text holding a control character, shown in hexadecimal,
/// and a text of its digits, both locally assigned.
#[test]
fn neighbours_shown_alike_are_told_apart_by_their_keys() {
    let mac = (ChassisSubtype::MacAddress, &[2_u8, 0, 0, 0, 0, 0x0a][..]);
    let port = (PortSubtype::InterfaceName, &b"swp7"[..]);
    let collisions = [
        (
            identified_by(mac, port),
            identified_by(
                (ChassisSubtype::LocallyAssigned, b"02:00:00:00:00:0a"),
                port,
            ),
        ),
        (
            identified_by(mac, (PortSubtype::AgentCircuitIdentifier, &[0xab, 0xcd])),
            identified_by(mac, (PortSubtype::LocallyAssigned, b"abcd")),
        ),
        (
            identified_by(mac, (PortSubtype::LocallyAssigned, &[0x01, 0x02])),
            identified_by(mac, (PortSubtype::LocallyAssigned, b"0102")),
        ),
    ];
    for (one, other) in collisions {
        assert_eq!(one.to_string(), other.to_string(), "shown alike");
        let told = facts(&[Change::Gone(one.clone()), Change::Gone(other.clone())]);
        let gone = &told.parameters["facts"];
        assert_ne!(
            gone[0]["neighbourGone"], gone[1]["neighbourGone"],
            "{one} told apart"
        );
    }
    let told = facts(&[Change::Gone(identified_by(
        (ChassisSubtype::LocallyAssigned, b"02:00:00:00:00:0a"),
        (PortSubtype::AgentCircuitIdentifier, &[0xab, 0xcd]),
    ))]);
    assert_eq!(
        told.parameters["facts"][0]["neighbourGone"],
        json!({
            "chassisSubtype": "locallyAssigned",
            "chassisIdentifier": "30323a30303a30303a30303a30303a3061",
            "portSubtype": "agentCircuitIdentifier",
            "portIdentifier": "abcd",
        })
    );
}

/// Verifies: REQ-NET-11. Technique: exhaustive. Oracle: specification.
///
/// Every subtype of a chassis's and a port's identifier is named by the
/// word the interface's description declares for it (tables 8-2, 8-3).
#[test]
fn every_identifier_s_subtype_is_named_by_its_word() {
    let chassis = [
        (ChassisSubtype::ChassisComponent, "chassisComponent"),
        (ChassisSubtype::InterfaceAlias, "interfaceAlias"),
        (ChassisSubtype::PortComponent, "portComponent"),
        (ChassisSubtype::MacAddress, "macAddress"),
        (ChassisSubtype::NetworkAddress, "networkAddress"),
        (ChassisSubtype::InterfaceName, "interfaceName"),
        (ChassisSubtype::LocallyAssigned, "locallyAssigned"),
    ];
    let ports = [
        (PortSubtype::InterfaceAlias, "interfaceAlias"),
        (PortSubtype::PortComponent, "portComponent"),
        (PortSubtype::MacAddress, "macAddress"),
        (PortSubtype::NetworkAddress, "networkAddress"),
        (PortSubtype::InterfaceName, "interfaceName"),
        (
            PortSubtype::AgentCircuitIdentifier,
            "agentCircuitIdentifier",
        ),
        (PortSubtype::LocallyAssigned, "locallyAssigned"),
    ];
    for ((chassis_subtype, chassis_word), (port_subtype, port_word)) in
        chassis.into_iter().zip(ports)
    {
        let told = facts(&[Change::Gone(identified_by(
            (chassis_subtype, b"a"),
            (port_subtype, b"b"),
        ))]);
        let gone = &told.parameters["facts"][0]["neighbourGone"];
        assert_eq!(gone["chassisSubtype"], chassis_word);
        assert_eq!(gone["portSubtype"], port_word);
        assert!(
            DEFINITION
                .description()
                .contains(&format!("  {chassis_word}")),
            "{chassis_word} declared"
        );
        assert!(
            DEFINITION.description().contains(&format!("  {port_word}")),
            "{port_word} declared"
        );
    }
}

/// Verifies: REQ-NET-11. Technique: exhaustive. Oracle: specification.
#[test]
fn every_capability_enabled_is_named_by_its_word() {
    let words = [
        "other",
        "repeater",
        "bridge",
        "accessPoint",
        "router",
        "telephone",
        "cableDevice",
        "station",
        "customerVlan",
        "serviceVlan",
        "twoPortRelay",
    ];
    for (bit, word) in words.iter().enumerate() {
        let neighbour = Neighbour {
            capabilities: Some(Capabilities {
                system: u16::MAX,
                enabled: 1 << bit,
            }),
            ..full()
        };
        let reply = facts(&[Change::Present(neighbour)]);
        assert_eq!(
            reply.parameters["facts"][0]["neighbour"]["capabilities"],
            json!([word]),
            "bit {bit}"
        );
    }
}

/// Verifies: REQ-NET-10. Technique: partition. Oracle: specification.
#[test]
fn a_refusal_is_the_interface_s_error_with_its_reason() {
    let reply = refused("a slot without its socket");
    assert_eq!(reply.error.as_deref(), Some(REFUSED));
    assert!(!reply.continues);
    let mut reason = Map::new();
    reason.insert(
        "reason".to_owned(),
        Value::String("a slot without its socket".to_owned()),
    );
    assert_eq!(reply.parameters, reason);
    assert!(
        DEFINITION.description().contains("error Refused"),
        "the description declares the error"
    );
}

/// Verifies: REQ-NET-10. Technique: exhaustive. Oracle: specification.
#[test]
fn every_slot_is_read_by_its_word_and_sits_above_the_engine_s_own_numbers() {
    for slot in Slot::ALL {
        assert_eq!(slot.word().parse::<Slot>(), Ok(slot));
        assert_eq!(slot.to_string(), slot.word());
        assert!(slot.number() >= FIRST);
    }
    assert_eq!(
        "Neighbours".parse::<Slot>(),
        Err(UnknownSlot("Neighbours".to_owned()))
    );
}

/// Verifies: REQ-NET-10. Technique: partition. Oracle: specification.
#[test]
fn a_neighbours_engine_s_list_sends_on_its_connection_writes_its_journal_and_copies_nothing() {
    let list = allow_list(&[Slot::Neighbours]).unwrap();
    let system_call = |name: &str| name.parse::<SystemCall>().unwrap();
    for (name, argument, value) in [
        // The numbers as Linux has them: the connection systemd hands at 3,
        // standard error at 2, F_GETFD 1 (include/uapi/asm-generic/fcntl.h).
        ("sendmsg", Argument::First, 3),
        ("write", Argument::First, 2),
        ("fcntl", Argument::Second, 1),
    ] {
        let conditions = list.restriction(system_call(name)).expect(name);
        assert_eq!(conditions.len(), 1, "{name}");
        assert_eq!(conditions[0].argument, argument, "{name}");
        assert_eq!(conditions[0].values, [value].into(), "{name}");
    }
    assert_eq!(restrictions(&[Slot::Neighbours]).unwrap().len(), 3);
    // Exactly these: no call that sends by an address, binds, connects,
    // sets an option, copies a descriptor, opens or starts anything.
    let listed: Vec<String> = list
        .entries()
        .iter()
        .map(|entry| entry.call.to_string())
        .collect();
    assert_eq!(
        listed,
        [
            "brk",
            "clock_gettime",
            "close",
            "exit_group",
            "fcntl",
            "futex",
            "madvise",
            "mmap",
            "mremap",
            "munmap",
            "ppoll",
            "recvfrom",
            "recvmsg",
            "rt_sigreturn",
            "sendmsg",
            "write",
        ]
    );
}

/// Verifies: REQ-NET-10, REQ-NET-179. Technique: partition. Oracle:
/// specification (roadmap M21.6: a filter keyed by the slots served).
#[test]
fn a_line_engine_s_list_adds_its_sends_by_its_card_its_unit_s_one_request_and_randomness() {
    let list = allow_list(&Slot::LINE).unwrap();
    let system_call = |name: &str| name.parse::<SystemCall>().unwrap();
    for (name, argument, value) in [
        // The numbers as Linux has them: the connection systemd hands at 3,
        // standard error at 2, F_GETFD 1 (include/uapi/asm-generic/fcntl.h).
        ("sendmsg", Argument::First, 3),
        ("write", Argument::First, 2),
        ("fcntl", Argument::Second, 1),
    ] {
        let conditions = list.restriction(system_call(name)).expect(name);
        assert_eq!(conditions.len(), 1, "{name}");
        assert_eq!(conditions[0].argument, argument, "{name}");
        assert_eq!(conditions[0].values, [value].into(), "{name}");
    }
    // A line's: sendto on its discovery and session slots (17, 18) naming no
    // address, ioctl on its unit (19) asking PPPIOCGIDLE64 alone
    // (include/uapi/linux/ppp-ioctl.h: _IOR('t', 63, struct ppp_idle64)).
    let sendto = list.restriction(system_call("sendto")).expect("sendto");
    assert_eq!(
        sendto
            .iter()
            .map(|condition| (condition.argument, condition.values.clone()))
            .collect::<Vec<_>>(),
        [
            (Argument::First, [17, 18].into()),
            (Argument::Fifth, [0].into()),
            (Argument::Sixth, [0].into()),
        ]
    );
    let ioctl = list.restriction(system_call("ioctl")).expect("ioctl");
    assert_eq!(
        ioctl
            .iter()
            .map(|condition| (condition.argument, condition.values.clone()))
            .collect::<Vec<_>>(),
        [
            (Argument::First, [19].into()),
            (Argument::Second, [0x8010_743f].into()),
        ]
    );
    assert_eq!(restrictions(&Slot::LINE).unwrap().len(), 5);
    // A line's calls come with all three of its slots alone: two of them
    // add none.
    assert_eq!(
        restrictions(&[Slot::Discovery, Slot::Session])
            .unwrap()
            .len(),
        3
    );
    let partial = allow_list(&[Slot::Discovery, Slot::Session]).unwrap();
    assert!(
        partial.restriction(system_call("sendto")).is_none()
            && !partial
                .entries()
                .iter()
                .any(|entry| ["sendto", "ioctl", "getrandom"].contains(&entry.call.word())),
        "no line's call without a line's three slots"
    );
    // Exactly these: no call that sends by an address, binds, connects,
    // sets an option, copies a descriptor, opens or starts anything.
    let listed: Vec<String> = list
        .entries()
        .iter()
        .map(|entry| entry.call.to_string())
        .collect();
    assert_eq!(
        listed,
        [
            "brk",
            "clock_gettime",
            "close",
            "exit_group",
            "fcntl",
            "futex",
            "getrandom",
            "ioctl",
            "madvise",
            "mmap",
            "mremap",
            "munmap",
            "ppoll",
            "recvfrom",
            "recvmsg",
            "rt_sigreturn",
            "sendmsg",
            "sendto",
            "write",
        ]
    );
}

/// Verifies: REQ-NET-10. Technique: partition. Oracle: specification.
#[test]
fn an_engine_whose_connection_is_off_its_number_ends_before_it_reads() {
    let (pair, _reconciler) = atomos_syscall::net::socketpair(
        atomos_syscall::net::AddressFamily::UNIX,
        atomos_syscall::net::SocketType::STREAM,
        None,
    )
    .unwrap();
    // A number no test of this program takes, and not the connection's.
    let connection = atomos_syscall::io::dup_at_slot(&pair, 100).unwrap();
    let number = std::os::fd::AsRawFd::as_raw_fd(&connection);
    assert_eq!(number, 100);
    let mut journal = Vec::new();
    assert_eq!(serve::serve(connection, &mut journal), 1);
    let said = String::from_utf8(journal).unwrap();
    assert!(
        said.contains(&format!(
            "the connection is at descriptor {number}, not at {CONNECTION}"
        )),
        "{said}"
    );
}
