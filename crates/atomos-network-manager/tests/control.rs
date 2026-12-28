// SPDX-License-Identifier: Apache-2.0

//! The one reader of what reaches the reconciler on its socket
//! (`atomos_network_manager::control`): every method read into its closed
//! request, every value held to its bound, and everything else refused
//! with the protocol's error naming the parameter -- a message that is no
//! call, a reply, an upgrade, an interface or a method not there, a
//! parameter not taken, of another type or out of bounds. And the seeds of
//! the three fuzz targets of the Network Manager's interface read as what
//! they stand for.

mod common;

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use atomos_error::said;
use atomos_hardware_address::HardwareAddress;
use atomos_json::{Value, json};
use atomos_network_manager::control::{
    CAUSE, Called, DESCRIPTION, ElementRequest, Error, Fact, INTERFACE, KEY, LONGEST, MOST,
    REFUSED, RESYNC_REQUIRED, Request, TOO_MANY, called, is_set_name, read,
};
use atomos_network_manager::explain::packet::{Packet, State};
use atomos_network_manager::hosting::reply::{Neighbour, NeighbourKey};
use atomos_network_manager::intended::{Lease, LeaseRoute, Served};
use atomos_network_manager::model::{Kind, Object};
use atomos_network_manager::snapshot;
use atomos_network_manager::transaction::Layers;
use atomos_varlink::message::{self, Call, Message};
use atomos_varlink::service::Failure;

use common::{fields, name, ours, prefix};

/// The request `method` with `parameters` reads as.
fn request(method: &str, parameters: Value) -> Request {
    called(&ours(method, parameters))
        .unwrap_or_else(|failure| panic!("{method} refused: {}", said(&failure)))
        .request
}

/// The parameter `method` with `parameters` is refused for.
fn invalid(method: &str, parameters: Value) -> String {
    match called(&ours(method, parameters)) {
        Err(Failure::InvalidParameter(name)) => name,
        other => panic!("{method} not refused a parameter: {other:?}"),
    }
}

/// `facts` refused: the parameter named.
fn fact_refused(fact: &Value) -> String {
    invalid("Ingest", json!({ "facts": [fact] }))
}

/// `element` refused: the parameter named.
fn element_refused(element: &Value) -> String {
    invalid("Enforce", json!({ "elements": [element] }))
}

/// An element asked for in the responder's set, with `fields` added.
fn element_fields(added: Value) -> Value {
    let mut element = json!({
        "set": "respond.quarantined",
        "element": "192.168.10.66/32",
        "cause": "a scan of the lan",
    });
    for (field, value) in fields(added) {
        element[field] = value;
    }
    element
}

/// A served lease of the lan's, with `fields` replaced.
fn served_fields(replaced: Value) -> Value {
    let mut served = json!({
        "network": "lan",
        "address": "192.168.10.50",
        "hardware": "02:00:00:00:00:01",
        "hostname": "printer",
        "expires": 1_800_003_600_u64,
    });
    for (field, value) in fields(replaced) {
        served[field] = value;
    }
    json!({ "servedLease": served })
}

#[test]
fn the_interface_names_its_errors_and_bounds() {
    assert_eq!(INTERFACE, "de.ts13.atomos.NetworkManager");
    assert!(
        DESCRIPTION.contains("interface de.ts13.atomos.NetworkManager\n"),
        "{DESCRIPTION}"
    );
    for error in [RESYNC_REQUIRED, REFUSED, TOO_MANY] {
        let (interface, member) = message::split(error).expect("an error's name");
        assert_eq!(interface, INTERFACE);
        assert!(
            DESCRIPTION.contains(&format!("error {member} (")),
            "{member} described"
        );
    }
    assert_eq!((LONGEST, MOST, CAUSE, KEY), (16 * 1024, 64, 256, 256));
}

#[test]
fn a_message_that_is_no_call_is_refused() {
    let error = read(b"{").expect_err("no JSON");
    assert!(matches!(error, Error::Message(_)));
    assert_eq!(error.to_string(), "the message could not be read");
    let error = read(br#"{"parameters":{}}"#).expect_err("a reply");
    assert!(matches!(error, Error::Reply));
    assert_eq!(error.to_string(), "a reply came where calls are answered");
    let error = read(br#"{"method":"de.ts13.atomos.NetworkManager.Nope"}"#).expect_err("refused");
    assert_eq!(
        error.to_string(),
        "the call is refused: org.varlink.service.MethodNotFound \
         (de.ts13.atomos.NetworkManager.Nope)"
    );
    assert!(
        matches!(&error, Error::Refused(Failure::MethodNotFound(method))
            if method == "de.ts13.atomos.NetworkManager.Nope")
    );
}

#[test]
fn a_call_read_keeps_its_flags() {
    let read = read(
        br#"{"method":"de.ts13.atomos.NetworkManager.Subscribe","parameters":{"kinds":["link"]},"more":true}"#,
    )
    .expect("a call");
    assert_eq!(
        read,
        Called {
            request: Request::Subscribe(BTreeSet::from([Kind::Link])),
            more: true,
            oneway: false,
        }
    );
    let oneway = called(&Call {
        oneway: true,
        ..ours("Snapshot", json!({}))
    })
    .expect("a call");
    assert!(oneway.oneway && !oneway.more);
    // A stream to a call that wants no reply is refused.
    assert_eq!(
        called(&Call {
            oneway: true,
            more: true,
            ..ours("Snapshot", json!({}))
        }),
        Err(Failure::InvalidParameter("more".to_owned()))
    );
    let plain = called(&ours("Snapshot", json!({}))).expect("a call");
    assert!(!plain.more && !plain.oneway);
}

#[test]
fn an_upgrade_an_interface_or_a_method_not_there_is_refused() {
    let upgrade = Call {
        upgrade: true,
        ..ours("Snapshot", json!({}))
    };
    assert_eq!(
        called(&upgrade),
        Err(Failure::InvalidParameter("upgrade".to_owned()))
    );
    let nameless = Call::new("nothing", atomos_json::Map::new());
    assert_eq!(
        called(&nameless),
        Err(Failure::MethodNotFound("nothing".to_owned()))
    );
    let other = Call::new("org.example.Other.Method", atomos_json::Map::new());
    assert_eq!(
        called(&other),
        Err(Failure::InterfaceNotFound("org.example.Other".to_owned()))
    );
    assert_eq!(
        called(&ours("Nope", json!({}))),
        Err(Failure::MethodNotFound(
            "de.ts13.atomos.NetworkManager.Nope".to_owned()
        ))
    );
}

#[test]
fn the_service_interface_s_calls_are_handed_on_whole() {
    let info = Call::new("org.varlink.service.GetInfo", atomos_json::Map::new());
    assert_eq!(
        called(&info).expect("a call").request,
        Request::Service(info)
    );
}

#[test]
fn subscribe_reads_its_kinds_once_each() {
    assert_eq!(
        request(
            "Subscribe",
            json!({ "kinds": ["network", "link", "lease", "servedLease", "enforcement", "learntRoute", "neighbour", "radio", "link"] })
        ),
        Request::Subscribe(Kind::ALL.into_iter().collect())
    );
    assert_eq!(invalid("Subscribe", json!({ "kinds": [] })), "kinds");
    assert_eq!(invalid("Subscribe", json!({ "kinds": ["route"] })), "kinds");
    assert_eq!(invalid("Subscribe", json!({ "kinds": [1] })), "kinds");
    assert_eq!(invalid("Subscribe", json!({ "kinds": "link" })), "kinds");
    assert_eq!(invalid("Subscribe", json!({})), "kinds");
    assert_eq!(
        invalid("Subscribe", json!({ "kinds": vec!["link"; MOST + 1] })),
        "kinds"
    );
    assert!(matches!(
        request("Subscribe", json!({ "kinds": vec!["link"; MOST] })),
        Request::Subscribe(_)
    ));
    assert_eq!(
        invalid("Subscribe", json!({ "kinds": ["link"], "since": 3 })),
        "since"
    );
}

#[test]
fn a_lease_is_read_with_its_router_and_routes_or_without() {
    let lease = |router: Option<IpAddr>, routes: Vec<LeaseRoute>| Fact::Lease {
        network: name("uplink"),
        lease: Lease {
            local: prefix("203.0.113.7/24"),
            router,
            routes,
        },
    };
    assert_eq!(
        request(
            "Ingest",
            json!({ "facts": [
                { "lease": {
                    "network": "uplink",
                    "address": "203.0.113.7/24",
                    "router": "203.0.113.1",
                    "routes": [
                        { "destination": "10.5.0.0/16", "gateway": "203.0.113.2" },
                        { "destination": "192.0.2.0/24", "gateway": null },
                        { "destination": "198.51.100.0/24" },
                    ],
                } },
                { "lease": { "network": "uplink", "address": "203.0.113.7/24", "router": null, "routes": [] } },
                { "lease": { "network": "uplink", "address": "203.0.113.7/24", "routes": [] } },
                { "leaseGone": { "network": "uplink" } },
            ]})
        ),
        Request::Ingest(vec![
            lease(
                Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
                vec![
                    LeaseRoute {
                        destination: prefix("10.5.0.0/16"),
                        gateway: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2))),
                    },
                    LeaseRoute {
                        destination: prefix("192.0.2.0/24"),
                        gateway: None,
                    },
                    LeaseRoute {
                        destination: prefix("198.51.100.0/24"),
                        gateway: None,
                    },
                ]
            ),
            lease(None, Vec::new()),
            lease(None, Vec::new()),
            Fact::LeaseGone {
                network: name("uplink"),
            },
        ])
    );
}

#[test]
fn a_lease_out_of_bounds_is_refused() {
    let lease = |address: Value, router: Value| json!({ "lease": { "network": "uplink", "address": address, "router": router, "routes": [] } });
    let routed = |routes: Value| json!({ "lease": { "network": "uplink", "address": "203.0.113.7/24", "routes": routes } });
    let many: Vec<Value> = (0..=MOST)
        .map(|which| json!({ "destination": format!("10.{which}.0.0/16") }))
        .collect();
    for refused in [
        // Its routes: there, a list of at most MOST, each to a network
        // written as one, not the default, through a host or on the link.
        json!({ "lease": { "network": "uplink", "address": "203.0.113.7/24" } }),
        routed(json!("10.5.0.0/16")),
        routed(json!(many)),
        routed(json!([{ "destination": "10.5.0.1/16" }])),
        routed(json!([{ "destination": "0.0.0.0/0", "gateway": "203.0.113.1" }])),
        routed(json!([{ "destination": "2001:db8::/32" }])),
        routed(json!([{ "destination": "10.5.0.0/16", "gateway": "255.255.255.255" }])),
        routed(json!([{ "destination": "10.5.0.0/16", "metric": 1 }])),
        routed(json!([{ "gateway": "203.0.113.1" }])),
        routed(json!(["10.5.0.0/16"])),
        lease(json!("2001:db8::7/64"), Value::Null),
        lease(json!("203.0.113.7/0"), Value::Null),
        lease(json!("203.0.113.7/33"), Value::Null),
        lease(json!("203.0.113.7"), Value::Null),
        lease(json!(7), Value::Null),
        lease(json!("203.0.113.7/24"), json!("0.0.0.0")),
        lease(json!("203.0.113.7/24"), json!("255.255.255.255")),
        lease(json!("203.0.113.7/24"), json!("224.0.0.1")),
        lease(json!("203.0.113.7/24"), json!("127.0.0.1")),
        lease(json!("203.0.113.7/24"), json!("0.1.2.3")),
        lease(json!("203.0.113.7/24"), json!("240.0.0.1")),
        lease(json!("203.0.113.7/24"), json!("2001:db8::1")),
        lease(json!("203.0.113.7/24"), json!(1)),
        json!({ "lease": { "network": "", "address": "203.0.113.7/24", "routes": [] } }),
        json!({ "lease": { "network": "a_name_too_long_", "address": "203.0.113.7/24", "routes": [] } }),
        json!({ "lease": { "network": 3, "address": "203.0.113.7/24", "routes": [] } }),
        json!({ "lease": { "address": "203.0.113.7/24", "routes": [] } }),
        json!({ "lease": { "network": "uplink", "address": "203.0.113.7/24", "routes": [], "dns": "x" } }),
        json!({ "lease": "uplink" }),
        json!({ "leaseGone": { "network": "a/b" } }),
        json!({ "leaseGone": { "network": "uplink", "address": "203.0.113.7" } }),
    ] {
        assert_eq!(fact_refused(&refused), "facts", "{refused}");
    }
}

#[test]
fn a_fact_is_one_field_of_four() {
    for refused in [
        json!({}),
        json!({ "lease": null }),
        json!({
            "leaseGone": { "network": "uplink" },
            "servedLeaseGone": { "network": "lan", "address": "192.168.10.50" },
        }),
        json!({ "route": {} }),
        json!("lease"),
    ] {
        assert_eq!(fact_refused(&refused), "facts", "{refused}");
    }
    assert_eq!(invalid("Ingest", json!({})), "facts");
    assert_eq!(invalid("Ingest", json!({ "facts": {} })), "facts");
    assert_eq!(
        invalid("Ingest", json!({ "facts": [], "from": "kea" })),
        "from"
    );
    // A call that tells nothing is refused, never waited on.
    assert_eq!(invalid("Ingest", json!({ "facts": [] })), "facts");
    let many = vec![json!({ "leaseGone": { "network": "uplink" } }); MOST + 1];
    assert_eq!(invalid("Ingest", json!({ "facts": many })), "facts");
}

#[test]
fn a_served_lease_is_read_with_its_name_or_without() {
    assert_eq!(
        request(
            "Ingest",
            json!({ "facts": [
                served_fields(json!({})),
                served_fields(json!({ "hostname": null, "address": "192.168.10.51" })),
                { "servedLeaseGone": { "network": "lan", "address": "192.168.10.50" } },
            ]})
        ),
        Request::Ingest(vec![
            Fact::ServedLease {
                network: name("lan"),
                address: Ipv4Addr::new(192, 168, 10, 50),
                served: Served {
                    hardware: HardwareAddress([2, 0, 0, 0, 0, 1]),
                    hostname: Some("printer".to_owned()),
                    expires: 1_800_003_600,
                },
            },
            Fact::ServedLease {
                network: name("lan"),
                address: Ipv4Addr::new(192, 168, 10, 51),
                served: Served {
                    hardware: HardwareAddress([2, 0, 0, 0, 0, 1]),
                    hostname: None,
                    expires: 1_800_003_600,
                },
            },
            Fact::ServedLeaseGone {
                network: name("lan"),
                address: Ipv4Addr::new(192, 168, 10, 50),
            },
        ])
    );
    // A client's own name is one the network's domain completes (RFC 2132
    // section 3.14): a number is one too.
    assert_eq!(
        request(
            "Ingest",
            json!({ "facts": [served_fields(json!({ "hostname": "12345" }))] })
        ),
        Request::Ingest(vec![Fact::ServedLease {
            network: name("lan"),
            address: Ipv4Addr::new(192, 168, 10, 50),
            served: Served {
                hardware: HardwareAddress([2, 0, 0, 0, 0, 1]),
                hostname: Some("12345".to_owned()),
                expires: 1_800_003_600,
            },
        }])
    );
}

#[test]
fn a_served_lease_out_of_bounds_is_refused() {
    for refused in [
        served_fields(json!({ "hardware": "02:00:00:00:00" })),
        served_fields(json!({ "hardware": "zz:00:00:00:00:01" })),
        served_fields(json!({ "hardware": "+2:00:00:00:00:01" })),
        served_fields(json!({ "hardware": "02:00:00:00:00:01:03" })),
        served_fields(json!({ "hardware": 2 })),
        served_fields(json!({ "hardware": null })),
        served_fields(json!({ "hostname": "-printer" })),
        served_fields(json!({ "hostname": "printer_1" })),
        served_fields(json!({ "hostname": "" })),
        served_fields(json!({ "hostname": 7 })),
        served_fields(json!({ "address": "0.0.0.0" })),
        served_fields(json!({ "address": "255.255.255.255" })),
        served_fields(json!({ "address": "239.1.2.3" })),
        served_fields(json!({ "address": "127.0.0.1" })),
        served_fields(json!({ "address": "240.0.0.1" })),
        served_fields(json!({ "address": "2001:db8::50" })),
        served_fields(json!({ "address": "192.168.10.50/24" })),
        served_fields(json!({ "expires": -1 })),
        served_fields(json!({ "expires": 1.5 })),
        served_fields(json!({ "expires": u64::MAX })),
        served_fields(json!({ "expires": null })),
        served_fields(json!({ "network": "a:b" })),
        served_fields(json!({ "client": "x" })),
        json!({ "servedLeaseGone": { "network": "lan", "address": "224.0.0.1" } }),
        json!({ "servedLeaseGone": { "network": "lan" } }),
    ] {
        assert_eq!(fact_refused(&refused), "facts", "{refused}");
    }
    // The largest count of seconds the protocol's integer holds is read.
    let largest = i64::MAX.unsigned_abs();
    assert!(matches!(
        &request("Ingest", json!({ "facts": [served_fields(json!({ "expires": largest }))] })),
        Request::Ingest(facts) if matches!(&facts[0], Fact::ServedLease { served, .. } if served.expires == largest)
    ));
}

/// A neighbour's key: a switch's port by its chassis's address and the
/// port's name.
fn key() -> NeighbourKey {
    NeighbourKey {
        chassis_subtype: "macAddress".to_owned(),
        chassis_identifier: "02000000000a".to_owned(),
        port_subtype: "interfaceName".to_owned(),
        port_identifier: "73777037".to_owned(),
    }
}

#[test]
fn a_fact_says_its_kind_and_network() {
    let facts = [
        (
            Fact::Lease {
                network: name("uplink"),
                lease: Lease {
                    local: prefix("203.0.113.7/24"),
                    router: None,
                    routes: Vec::new(),
                },
            },
            Kind::Lease,
        ),
        (
            Fact::LeaseGone {
                network: name("uplink"),
            },
            Kind::Lease,
        ),
        (
            Fact::ServedLease {
                network: name("uplink"),
                address: Ipv4Addr::new(192, 168, 10, 50),
                served: Served {
                    hardware: HardwareAddress([2, 0, 0, 0, 0, 1]),
                    hostname: None,
                    expires: 1,
                },
            },
            Kind::ServedLease,
        ),
        (
            Fact::ServedLeaseGone {
                network: name("uplink"),
                address: Ipv4Addr::new(192, 168, 10, 50),
            },
            Kind::ServedLease,
        ),
        (
            Fact::Neighbour {
                link: name("uplink"),
                neighbour: Neighbour {
                    key: key(),
                    chassis: "02:00:00:00:00:0a".to_owned(),
                    port: "swp7".to_owned(),
                    time_to_live: 120,
                    port_description: None,
                    system_name: None,
                    system_description: None,
                    capabilities: None,
                    management_addresses: Vec::new(),
                },
            },
            Kind::Neighbour,
        ),
        (
            Fact::NeighbourGone {
                link: name("uplink"),
                key: key(),
            },
            Kind::Neighbour,
        ),
    ];
    for (fact, kind) in facts {
        assert_eq!(fact.kind(), kind);
        assert_eq!(fact.subject(), &name("uplink"));
    }
}

#[test]
fn an_element_is_read_with_its_timeout_and_removal() {
    assert_eq!(
        request(
            "Enforce",
            json!({ "elements": [
                element_fields(json!({})),
                element_fields(json!({ "timeout": 600, "remove": false, "element": "10.0.0.0/8" })),
                element_fields(json!({ "timeout": u32::MAX, "remove": true, "cause": "x".repeat(CAUSE) })),
                element_fields(json!({ "timeout": null, "remove": null })),
            ]})
        ),
        Request::Enforce(vec![
            ElementRequest {
                set: "respond.quarantined".to_owned(),
                element: prefix("192.168.10.66/32"),
                timeout: None,
                cause: "a scan of the lan".to_owned(),
                remove: false,
            },
            ElementRequest {
                set: "respond.quarantined".to_owned(),
                element: prefix("10.0.0.0/8"),
                timeout: Some(600),
                cause: "a scan of the lan".to_owned(),
                remove: false,
            },
            ElementRequest {
                set: "respond.quarantined".to_owned(),
                element: prefix("192.168.10.66/32"),
                timeout: Some(u32::MAX),
                cause: "x".repeat(CAUSE),
                remove: true,
            },
            ElementRequest {
                set: "respond.quarantined".to_owned(),
                element: prefix("192.168.10.66/32"),
                timeout: None,
                cause: "a scan of the lan".to_owned(),
                remove: false,
            },
        ])
    );
}

#[test]
fn an_element_out_of_bounds_is_refused() {
    for refused in [
        element_fields(json!({ "set": "" })),
        element_fields(json!({ "set": "s".repeat(65) })),
        element_fields(json!({ "set": "respond-quarantined" })),
        element_fields(json!({ "set": 1 })),
        element_fields(json!({ "set": null })),
        element_fields(json!({ "element": "192.168.10.66/24" })),
        element_fields(json!({ "element": "2001:db8::/64" })),
        element_fields(json!({ "element": "192.168.10.66" })),
        element_fields(json!({ "element": null })),
        element_fields(json!({ "timeout": 0 })),
        element_fields(json!({ "timeout": u64::from(u32::MAX) + 1 })),
        element_fields(json!({ "timeout": -5 })),
        element_fields(json!({ "timeout": "600" })),
        element_fields(json!({ "cause": "" })),
        element_fields(json!({ "cause": "x".repeat(CAUSE + 1) })),
        element_fields(json!({ "cause": "a\ttab" })),
        element_fields(json!({ "cause": "a scan of the caf\u{e9}" })),
        element_fields(json!({ "cause": 7 })),
        element_fields(json!({ "cause": null })),
        element_fields(json!({ "remove": "yes" })),
        element_fields(json!({ "owner": "respond" })),
        json!(["respond.quarantined"]),
    ] {
        assert_eq!(element_refused(&refused), "elements", "{refused}");
    }
    assert_eq!(invalid("Enforce", json!({})), "elements");
    assert_eq!(
        invalid(
            "Enforce",
            json!({ "elements": vec![element_fields(json!({})); MOST + 1] })
        ),
        "elements"
    );
    assert_eq!(
        invalid("Enforce", json!({ "elements": [], "force": true })),
        "force"
    );
}

#[test]
fn a_set_s_name_is_what_nftables_names_one_with() {
    assert!(is_set_name("respond.quarantined"));
    assert!(is_set_name("a"));
    assert!(is_set_name("A_9"));
    assert!(is_set_name(&"s".repeat(64)));
    assert!(!is_set_name(""));
    assert!(!is_set_name(&"s".repeat(65)));
    assert!(!is_set_name("a-b"));
    assert!(!is_set_name("a b"));
    assert!(!is_set_name("\u{e4}"));
}

#[test]
fn acknowledge_reads_a_generation() {
    assert_eq!(
        request("Acknowledge", json!({ "generation": 7 })),
        Request::Acknowledge(7)
    );
    let largest = i64::MAX.unsigned_abs();
    assert_eq!(
        request("Acknowledge", json!({ "generation": largest })),
        Request::Acknowledge(largest)
    );
    for refused in [
        json!({}),
        json!({ "generation": largest + 1 }),
        json!({ "generation": -1 }),
        json!({ "generation": "7" }),
        json!({ "generation": null }),
    ] {
        assert_eq!(
            invalid("Acknowledge", refused.clone()),
            "generation",
            "{refused}"
        );
    }
    assert_eq!(
        invalid("Acknowledge", json!({ "generation": 7, "set": "x" })),
        "set"
    );
}

#[test]
fn explain_reads_a_kind_and_a_key() {
    assert_eq!(
        request(
            "Explain",
            json!({ "kind": "servedLease", "key": "lan/192.168.10.50" })
        ),
        Request::Explain((Kind::ServedLease, "lan/192.168.10.50".to_owned()))
    );
    assert_eq!(
        request("Explain", json!({ "kind": "link", "key": "k".repeat(KEY) })),
        Request::Explain((Kind::Link, "k".repeat(KEY)))
    );
    assert_eq!(
        invalid("Explain", json!({ "kind": "route", "key": "x" })),
        "kind"
    );
    assert_eq!(invalid("Explain", json!({ "kind": 1, "key": "x" })), "kind");
    assert_eq!(invalid("Explain", json!({ "key": "x" })), "kind");
    assert_eq!(invalid("Explain", json!({ "kind": "link" })), "key");
    assert_eq!(
        invalid("Explain", json!({ "kind": "link", "key": 1 })),
        "key"
    );
    assert_eq!(
        invalid(
            "Explain",
            json!({ "kind": "link", "key": "k".repeat(KEY + 1) })
        ),
        "key"
    );
    assert_eq!(
        invalid(
            "Explain",
            json!({ "kind": "link", "key": "x", "all": true })
        ),
        "all"
    );
}

/// Verifies: REQ-OBSERVE-286. Technique: partition. Oracle: specification.
///
/// The pseudonymised form unless the full one is asked for by a boolean;
/// nothing else is taken.
#[test]
fn snapshot_takes_whether_the_full_form_is_asked_for() {
    assert_eq!(
        request("Snapshot", json!({})),
        Request::Snapshot { full: false }
    );
    assert_eq!(
        request("Snapshot", json!({ "full": null })),
        Request::Snapshot { full: false }
    );
    assert_eq!(
        request("Snapshot", json!({ "full": false })),
        Request::Snapshot { full: false }
    );
    assert_eq!(
        request("Snapshot", json!({ "full": true })),
        Request::Snapshot { full: true }
    );
    assert_eq!(invalid("Snapshot", json!({ "full": "yes" })), "full");
    assert_eq!(
        invalid("Snapshot", json!({ "pseudonymous": true })),
        "pseudonymous"
    );
}

/// A packet's fields, `added` over a new TCP connection's from the lan.
fn packet_fields(added: Value) -> Value {
    let mut packet = json!({
        "input": "lan",
        "protocol": 6,
        "source": "192.168.10.50",
        "destination": "198.51.100.7",
    });
    if let (Value::Object(packet), Value::Object(added)) = (&mut packet, added) {
        packet.extend(added);
    }
    json!({ "packet": packet })
}

/// Verifies: REQ-NET-703. Technique: partition, boundary. Oracle:
/// specification.
///
/// A packet read whole: its interfaces as the plan spells them, IPv4
/// addresses of any kind, the protocol, its ports and ICMP type within
/// their fields, its flags by their words each once, a state of the
/// tracker's -- a new connection's where none is said.
#[test]
fn explain_packet_reads_a_packet() {
    let plain = Packet {
        input: Some(name("lan")),
        output: None,
        protocol: 6,
        source: Ipv4Addr::new(192, 168, 10, 50),
        destination: Ipv4Addr::new(198, 51, 100, 7),
        source_port: None,
        destination_port: None,
        icmp_type: None,
        flags: None,
        state: State::New,
    };
    assert_eq!(
        request("ExplainPacket", packet_fields(json!({}))),
        Request::ExplainPacket(plain.clone())
    );
    assert_eq!(
        request(
            "ExplainPacket",
            packet_fields(json!({
                "input": null,
                "output": "wan",
                "protocol": 255,
                "destination": "255.255.255.255",
                "sourcePort": 0,
                "destinationPort": 65535,
                "icmpType": 255,
                "flags": ["urg", "fin", "syn", "rst", "psh", "ack"],
                "state": "established",
            }))
        ),
        Request::ExplainPacket(Packet {
            input: None,
            output: Some(name("wan")),
            protocol: 255,
            source: Ipv4Addr::new(192, 168, 10, 50),
            destination: Ipv4Addr::BROADCAST,
            source_port: Some(0),
            destination_port: Some(65535),
            icmp_type: Some(255),
            flags: Some(0b11_1111),
            state: State::Established,
        })
    );
    for state in State::ALL {
        assert_eq!(
            request(
                "ExplainPacket",
                packet_fields(json!({ "state": state.word(), "flags": [] })),
            ),
            Request::ExplainPacket(Packet {
                state,
                flags: Some(0),
                ..plain.clone()
            })
        );
    }
    for refused in [
        json!({ "protocol": 256 }),
        json!({ "protocol": -1 }),
        json!({ "protocol": null }),
        json!({ "source": "2001:db8::1" }),
        json!({ "destination": "198.51.100" }),
        json!({ "destination": 7 }),
        json!({ "sourcePort": 65536 }),
        json!({ "destinationPort": "22" }),
        json!({ "icmpType": 256 }),
        json!({ "flags": ["syn", "syn"] }),
        json!({ "flags": ["push"] }),
        json!({ "flags": "syn" }),
        json!({ "flags": ["fin", "syn", "rst", "psh", "ack", "urg", "ecn"] }),
        json!({ "state": "untracked" }),
        json!({ "state": 8 }),
        json!({ "input": "a name longer than any" }),
        json!({ "output": 1 }),
        json!({ "mark": 1 }),
    ] {
        assert_eq!(
            invalid("ExplainPacket", packet_fields(refused.clone())),
            "packet",
            "{refused}"
        );
    }
    assert_eq!(invalid("ExplainPacket", json!({ "packet": 1 })), "packet");
    assert_eq!(invalid("ExplainPacket", json!({})), "packet");
    assert_eq!(
        invalid("ExplainPacket", json!({ "packet": {}, "why": true })),
        "why"
    );
}

#[test]
fn configured_reads_its_networks() {
    assert_eq!(
        request("Configured", json!({ "networks": ["lan", "uplink"] })),
        Request::Configured(vec![name("lan"), name("uplink")])
    );
    assert_eq!(invalid("Configured", json!({ "networks": [] })), "networks");
    for refused in [
        json!({ "networks": ["a b"] }),
        json!({ "networks": [3] }),
        json!({ "networks": "lan" }),
        json!({ "networks": vec!["lan"; MOST + 1] }),
        json!({}),
    ] {
        assert_eq!(
            invalid("Configured", refused.clone()),
            "networks",
            "{refused}"
        );
    }
    assert_eq!(
        invalid("Configured", json!({ "networks": [], "wait": true })),
        "wait"
    );
}

/// The seeds of the fuzz target `target`, by name.
fn seeds(target: &str) -> Vec<(String, Vec<u8>)> {
    let directory = format!("{}/../../fuzz/corpus/{target}", env!("CARGO_MANIFEST_DIR"));
    let mut seeds: Vec<(String, Vec<u8>)> = std::fs::read_dir(&directory)
        .expect("the seeds")
        .map(|entry| {
            let path = entry.expect("a seed").path();
            (
                path.file_name()
                    .expect("a name")
                    .to_string_lossy()
                    .into_owned(),
                std::fs::read(&path).expect("a seed"),
            )
        })
        .collect();
    seeds.sort();
    seeds
}

#[test]
fn the_control_fuzzer_s_seeds_are_read_as_what_they_stand_for() {
    // The seeds written by hand, by their names: the corpus grows by the
    // inputs the continuous fuzzing finds, each named by the day it was
    // imported (`cargo xtask __continuous import`), which no test names.
    let seeds: Vec<(String, Vec<u8>)> = seeds("read_control_messages")
        .into_iter()
        .filter(|(name, _)| {
            std::path::Path::new(name)
                .extension()
                .is_some_and(|extension| extension == "bin")
        })
        .collect();
    let names: Vec<&str> = seeds.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        names,
        [
            "enforce.bin",
            "explain.bin",
            "ingest.bin",
            "refused.bin",
            "stream.bin"
        ]
    );
    let read_all = |bytes: &[u8]| -> Vec<Result<Called, String>> {
        bytes
            .split(|byte| *byte == 0)
            .filter(|piece| !piece.is_empty())
            .map(|piece| read(piece).map_err(|error| said(&error)))
            .collect()
    };
    let enforce = read_all(&seeds[0].1);
    assert!(
        matches!(&enforce[..], [Ok(Called { request: Request::Enforce(elements), .. })] if elements.len() == 2),
        "{enforce:?}"
    );
    let explain = read_all(&seeds[1].1);
    assert!(
        matches!(&explain[..], [
            Ok(Called { request: Request::ExplainPacket(forwarded), .. }),
            Ok(Called { request: Request::ExplainPacket(sent), .. }),
            Ok(Called { request: Request::Snapshot { full: true }, .. }),
        ] if forwarded.output.is_some()
            && forwarded.flags.is_some()
            && sent.input.is_none()
            && sent.icmp_type == Some(8)
            && sent.state == State::Related),
        "{explain:?}"
    );
    let ingest = read_all(&seeds[2].1);
    assert!(
        matches!(&ingest[..], [Ok(Called { request: Request::Ingest(facts), .. })]
            if facts.len() == 4
                && matches!(&facts[0], Fact::Lease { lease, .. } if lease.routes.len() == 1)),
        "{ingest:?}"
    );
    let refused = read_all(&seeds[3].1);
    assert_eq!(
        refused,
        [Err(
            "the call is refused: org.varlink.service.InvalidParameter (facts)".to_owned()
        )]
    );
    let stream = read_all(&seeds[4].1);
    assert_eq!(stream.len(), 5, "{stream:?}");
    assert!(stream.iter().all(Result::is_ok), "{stream:?}");
    assert!(matches!(
        &stream[0],
        Ok(Called {
            request: Request::Service(_),
            ..
        })
    ));
}

#[test]
fn the_varlink_fuzzer_s_seeds_are_read_as_what_they_stand_for() {
    let seeds = seeds("read_varlink_message");
    let names: Vec<&str> = seeds.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        names,
        [
            "call.json",
            "error.json",
            "float.json",
            "malformed.json",
            "reply.json"
        ]
    );
    // What reads is written again and reads back as itself: a number of
    // more digits than a double holds, too, found by the fuzz target.
    for (seed, bytes) in &seeds {
        let Ok(read) = message::read(bytes) else {
            continue;
        };
        let written = match &read {
            Message::Call(call) => call.json(),
            Message::Reply(reply) => reply.json(),
        };
        assert_eq!(message::read(&written).ok(), Some(read), "{seed}");
    }
    let call = message::read(&seeds[0].1).expect("a call");
    assert!(
        matches!(&call, Message::Call(call) if call.more && call.oneway && !call.upgrade),
        "{call:?}"
    );
    let failed = message::read(&seeds[1].1).expect("an error");
    assert!(
        matches!(&failed, Message::Reply(reply)
            if reply.error.as_deref() == Some("org.varlink.service.InvalidParameter")),
        "{failed:?}"
    );
    assert!(message::read(&seeds[3].1).is_err());
    let reply = message::read(&seeds[4].1).expect("a reply");
    assert!(
        matches!(&reply, Message::Reply(reply) if reply.continues && reply.error.is_none()),
        "{reply:?}"
    );
}

#[test]
fn the_snapshot_fuzzer_s_seeds_are_read_as_what_they_stand_for() {
    let seeds = seeds("read_model_snapshot");
    let names: Vec<&str> = seeds.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        names,
        ["empty.json", "kept.json", "linked.json", "refused.json"]
    );
    let empty = snapshot::read(&seeds[0].1).expect("a kept model");
    assert_eq!(empty.model.generation, 0);
    assert_eq!(empty.model.lineage, "5c0f6a1e2d3b4c5d6e7f8091a2b3c4d5");
    let kept = snapshot::read(&seeds[1].1).expect("a kept model");
    let layers = snapshot::layers(&kept.model).expect("its layers");
    assert_eq!(layers.facts.leases.len(), 1);
    assert_eq!(layers.facts.served.len(), 1);
    assert_eq!(layers.enforcement.elements.len(), 1);
    assert_eq!(kept.model.history.len(), 2);
    // Links with a carrier, none and none said: read, and no layer's.
    let linked = snapshot::read(&seeds[2].1).expect("a kept model");
    let carriers: Vec<Option<bool>> = linked
        .model
        .entries
        .values()
        .filter_map(|entry| match &entry.object {
            Object::Link(link) => Some(link.carrier),
            _ => None,
        })
        .collect();
    assert_eq!(carriers, [None, Some(true), Some(false)]);
    assert_eq!(
        snapshot::layers(&linked.model).expect("its layers"),
        Layers::default()
    );
    let refused = snapshot::read(&seeds[3].1).expect_err("refused");
    assert_eq!(
        refused.to_string(),
        "its object servedLease lan/192.168.10.51 does not hold together"
    );
}

/// Verifies: REQ-NAMESPACE-6. Technique: partition, the interface's name,
/// its errors and its socket. Oracle: specification, decision 0319's
/// names.
#[test]
fn every_interface_atomos_serves_is_named_within_its_namespace_at_its_socket() {
    assert_eq!(
        atomos_network_manager::control::DEFINITION.name(),
        "de.ts13.atomos.NetworkManager"
    );
    assert_eq!(
        atomos_network_manager::control::INTERFACE,
        "de.ts13.atomos.NetworkManager"
    );
    assert_eq!(
        atomos_network_manager::program::SOCKET,
        "/run/atomos-network-manager/de.ts13.atomos.NetworkManager"
    );
    for (error, name) in [
        (
            atomos_network_manager::control::RESYNC_REQUIRED,
            "de.ts13.atomos.NetworkManager.ResyncRequired",
        ),
        (
            atomos_network_manager::control::REFUSED,
            "de.ts13.atomos.NetworkManager.Refused",
        ),
        (
            atomos_network_manager::control::TOO_MANY,
            "de.ts13.atomos.NetworkManager.TooMany",
        ),
    ] {
        assert_eq!(error, name);
    }
}
