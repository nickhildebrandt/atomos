// SPDX-License-Identifier: Apache-2.0

//! The capture's interface, `de.ts13.atomos.IntrusionDetection.Capture`
//! (its description is `data/de.ts13.atomos.IntrusionDetection.Capture.varlink`):
//! the one call `Capture` the reconciler makes, read into the
//! [`Networks`] it names, with the sockets beside it; the call written, as
//! the reconciler and the tests make it; and the counts the engine answers
//! with.
//!
//! The call comes from the reconciler, the one peer of the engine's
//! connection, and is read strictly all the same: a parameter the method
//! does not take, a network named twice or without a home prefix, a prefix
//! that does not read, a socket not named, an own address that is not
//! IPv4's, whether this machine serves it not said, a partner whose card
//! does not read, with no IPv4 address or one that is not IPv4's, or one on
//! a network it does not serve, a policy of another word, or descriptors of
//! another count than the networks refuse it. Every network the reconciler
//! serves has prefixes of its own; one without would make `HOME_NET` empty,
//! a rule's `$HOME_NET` match nothing and `$EXTERNAL_NET` everything.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use atomos_dhcp::message::HardwareAddress;
use atomos_ip_address::Prefix;
use atomos_json::{Map, Value, json};
use atomos_varlink::message::{Call, Reply};
use atomos_varlink::service::{Failure, Interface};

use crate::network::{Network, Networks, Partner};
use crate::policy::Policy;

/// The interface: its name, atomos's own (decision 0319), and its
/// description, which declares it.
pub const DEFINITION: Interface = Interface::new(
    atomos_namespace::name!("IntrusionDetection", "Capture"),
    include_str!(concat!(
        "../../data/",
        atomos_namespace::reverse_domain!("IntrusionDetection", "Capture"),
        ".varlink"
    )),
);

/// The method the reconciler calls.
pub const CAPTURE: &str =
    atomos_namespace::reverse_domain!("IntrusionDetection", "Capture", "Capture");

/// The error a call that cannot be served as asked is answered with.
pub const REFUSED: &str =
    atomos_namespace::reverse_domain!("IntrusionDetection", "Capture", "Refused");

/// The longest call the engine reads, NUL not counted: a router's networks
/// with their prefixes, with room to spare.
pub const LONGEST_CALL: usize = 64 * 1024;

/// The most networks one call names: one socket each, each at a slot
/// below the engine's limit of descriptors.
pub const MOST_NETWORKS: usize = 64;

/// The interface's word of each policy: its configuration word, a hyphen
/// as Varlink's enumerations write it, in camel case.
fn policy_word(policy: Policy) -> &'static str {
    match policy {
        Policy::BsdRight => "bsdRight",
        other => other.word(),
    }
}

/// A parameter refused.
fn invalid(name: &str) -> Failure {
    Failure::InvalidParameter(name.to_owned())
}

/// The card `text` names, six bytes of two hexadecimal digits each apart
/// by colons, as a card's address is written.
fn hardware(text: &str) -> Option<[u8; 6]> {
    let mut address = [0_u8; 6];
    let mut parts = text.split(':');
    for byte in &mut address {
        let part = parts.next().filter(|part| {
            part.len() == 2 && part.bytes().all(|digit| digit.is_ascii_hexdigit())
        })?;
        *byte = u8::from_str_radix(part, 16).ok()?;
    }
    parts.next().is_none().then_some(address)
}

/// One partner of a network, read: its card and its IPv4 addresses
/// there, at least one, and nothing else.
fn partner(value: &Value) -> Option<Partner> {
    let fields = value.as_object()?;
    if fields
        .keys()
        .any(|key| !["card", "addresses"].contains(&key.as_str()))
    {
        return None;
    }
    let card = fields.get("card")?.as_str().and_then(hardware)?;
    let addresses = fields
        .get("addresses")?
        .as_array()
        .filter(|addresses| !addresses.is_empty())?
        .iter()
        .map(|value| value.as_str()?.parse::<Ipv4Addr>().ok())
        .collect::<Option<Vec<_>>>()?;
    Some(Partner { card, addresses })
}

/// One network of the call, read.
fn network(value: &Value) -> Result<Network, Failure> {
    let Some(fields) = value.as_object() else {
        return Err(invalid("networks"));
    };
    if fields.keys().any(|key| {
        ![
            "name", "home", "socket", "own", "serves", "partners", "overlaps",
        ]
        .contains(&key.as_str())
    }) {
        return Err(invalid("networks"));
    }
    let name = fields
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| invalid("name"))?;
    let prefix = |value: &Value| value.as_str().and_then(|text| text.parse::<Prefix>().ok());
    let home = fields
        .get("home")
        .and_then(Value::as_array)
        .filter(|home| !home.is_empty())
        .ok_or_else(|| invalid("home"))?
        .iter()
        .map(|value| prefix(value).ok_or_else(|| invalid("home")))
        .collect::<Result<Vec<_>, _>>()?;
    let socket = fields
        .get("socket")
        .and_then(Value::as_str)
        .filter(|socket| !socket.is_empty())
        .ok_or_else(|| invalid("socket"))?;
    let own = fields
        .get("own")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("own"))?
        .iter()
        .map(|value| {
            value
                .as_str()
                .and_then(|text| text.parse::<Ipv4Addr>().ok())
                .ok_or_else(|| invalid("own"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let serves = fields
        .get("serves")
        .and_then(Value::as_bool)
        .ok_or_else(|| invalid("serves"))?;
    let partners = fields
        .get("partners")
        .and_then(Value::as_array)
        .filter(|partners| serves || partners.is_empty())
        .ok_or_else(|| invalid("partners"))?
        .iter()
        .map(|value| partner(value).ok_or_else(|| invalid("partners")))
        .collect::<Result<Vec<_>, _>>()?;
    let mut read = Network::new(name, home).on(socket, own);
    if serves {
        read = read.serving(partners);
    }
    let overlaps = match fields.get("overlaps") {
        None => &Vec::new(),
        Some(overlaps) => overlaps.as_array().ok_or_else(|| invalid("overlaps"))?,
    };
    for overlap in overlaps {
        let at = overlap.get("prefix").and_then(prefix);
        let policy = overlap
            .get("policy")
            .and_then(Value::as_str)
            .and_then(|word| {
                Policy::ALL
                    .into_iter()
                    .find(|policy| policy_word(*policy) == word)
            });
        let (Some(at), Some(policy)) = (at, policy) else {
            return Err(invalid("overlaps"));
        };
        read = read.with_policy(at, policy);
    }
    Ok(read)
}

/// The call `call`, with `handed` descriptors beside it, read: the
/// networks to watch, in the order of their sockets.
///
/// # Errors
///
/// The service interface's [`Failure`]: `MethodNotFound` for another
/// method; `ExpectedMore` for a call that wants no stream of replies --
/// without `more`, or one-way --; `InvalidParameter` for a call that
/// asks an upgrade, a parameter not taken, a network that does not read,
/// has no home prefix, names no socket or an own address that is not
/// IPv4's, does not say whether this machine serves it, names a partner
/// that does not read or one where it does not serve, or is named twice,
/// none or more than [`MOST_NETWORKS`], or descriptors of another count
/// than the networks.
pub fn read_capture(call: &Call, handed: usize) -> Result<Networks, Failure> {
    if call.method != CAPTURE {
        return Err(Failure::MethodNotFound(call.method.clone()));
    }
    if !call.more || call.oneway {
        return Err(Failure::ExpectedMore);
    }
    if call.upgrade {
        return Err(invalid("upgrade"));
    }
    if let Some(unknown) = call.parameters.keys().find(|name| *name != "networks") {
        return Err(invalid(unknown));
    }
    let Some(Value::Array(values)) = call.parameters.get("networks") else {
        return Err(invalid("networks"));
    };
    if values.is_empty() || values.len() > MOST_NETWORKS || values.len() != handed {
        return Err(invalid("networks"));
    }
    let mut networks = Networks::new();
    let mut names = BTreeSet::new();
    for value in values {
        let network = network(value)?;
        if !names.insert(network.name().to_owned()) {
            return Err(invalid("name"));
        }
        networks.add(network).map_err(|_| invalid("networks"))?;
    }
    Ok(networks)
}

/// The call the reconciler makes of the engine for `networks`, their
/// sockets beside it in that order.
#[must_use]
pub fn capture_call(networks: &[Network]) -> Call {
    let networks: Vec<Value> = networks
        .iter()
        .map(|network| {
            let overlaps: Vec<Value> = network
                .policies()
                .iter()
                .map(|(prefix, policy)| {
                    json!({ "prefix": prefix.to_string(), "policy": policy_word(*policy) })
                })
                .collect();
            let home: Vec<Value> = network
                .home()
                .iter()
                .map(|prefix| Value::String(prefix.to_string()))
                .collect();
            let own: Vec<Value> = network
                .own()
                .iter()
                .map(|address| Value::String(address.to_string()))
                .collect();
            let partners: Vec<Value> = network
                .partners()
                .iter()
                .map(|partner| {
                    let addresses: Vec<Value> = partner
                        .addresses
                        .iter()
                        .map(|address| Value::String(address.to_string()))
                        .collect();
                    json!({
                        "card": HardwareAddress(partner.card).to_string(),
                        "addresses": addresses,
                    })
                })
                .collect();
            json!({
                "name": network.name(),
                "home": home,
                "socket": network.socket(),
                "own": own,
                "serves": network.serves(),
                "partners": partners,
                "overlaps": overlaps,
            })
        })
        .collect();
    let mut parameters = Map::new();
    parameters.insert("networks".to_owned(), Value::Array(networks));
    Call {
        more: true,
        ..Call::new(CAPTURE, parameters)
    }
}

/// What the engine has read of one network's socket, as it answers it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Counts {
    /// The network's name.
    pub network: String,
    /// The frames read.
    pub frames: u64,
    /// Their bytes.
    pub bytes: u64,
    /// The frames longer than the room a frame is read into, read cut.
    pub cut: u64,
    /// The frames the kernel handed the socket, by its statistics.
    pub handed: u64,
    /// The frames the kernel lost because the socket's queue was full.
    pub lost: u64,
}

/// The reply that says `counts`, one for each network in the call's order;
/// `continues` while more replies follow.
#[must_use]
pub fn counts(counts: &[Counts], continues: bool) -> Reply {
    let counts: Vec<Value> = counts
        .iter()
        .map(|counts| {
            json!({
                "network": counts.network,
                "frames": counts.frames,
                "bytes": counts.bytes,
                "cut": counts.cut,
                "handed": counts.handed,
                "lost": counts.lost,
            })
        })
        .collect();
    let mut parameters = Map::new();
    parameters.insert("counts".to_owned(), Value::Array(counts));
    Reply {
        continues,
        ..Reply::new(parameters)
    }
}

/// The reply that refuses the call for `reason`.
#[must_use]
pub fn refused(reason: &str) -> Reply {
    let mut parameters = Map::new();
    parameters.insert("reason".to_owned(), Value::String(reason.to_owned()));
    Reply::failed(REFUSED, parameters)
}

#[cfg(test)]
mod tests {
    use atomos_ip_address::Prefix;
    use atomos_json::{Value, json};
    use atomos_varlink::message::Call;
    use atomos_varlink::service::Failure;

    use super::{Counts, REFUSED, capture_call, counts, invalid, read_capture, refused};
    use crate::network::{Network, NetworkId, Partner};
    use crate::policy::Policy;

    /// The household's network, its home one prefix, on the router's
    /// socket by its slot, where the router holds 192.168.1.1.
    fn household() -> Network {
        Network::new(
            "household",
            vec!["192.168.1.0/24".parse().expect("a prefix")],
        )
        .on(
            "pci-0000:03:00.0",
            vec!["192.168.1.1".parse().expect("an address")],
        )
    }

    /// Verifies: REQ-IDS-18. Technique: partition. Oracle: specification.
    /// Varlink's answer to a call that wants no stream of replies is
    /// `org.varlink.service.ExpectedMore`, not a parameter refused.
    #[test]
    fn a_call_without_more_or_one_way_is_answered_expected_more() {
        let call = capture_call(&[household()]);
        assert!(read_capture(&call, 1).is_ok());
        let without = Call {
            more: false,
            ..call.clone()
        };
        assert_eq!(read_capture(&without, 1), Err(Failure::ExpectedMore));
        let one_way = Call {
            oneway: true,
            ..call.clone()
        };
        assert_eq!(read_capture(&one_way, 1), Err(Failure::ExpectedMore));
        let upgrade = Call {
            upgrade: true,
            ..call
        };
        assert_eq!(
            read_capture(&upgrade, 1),
            Err(Failure::InvalidParameter("upgrade".to_owned()))
        );
    }

    /// Verifies: REQ-IDS-18. Technique: boundary. Oracle: specification.
    /// A network without a home prefix is refused: its `HOME_NET` would be
    /// empty.
    #[test]
    fn a_network_without_a_home_prefix_is_refused() {
        let call = capture_call(&[
            Network::new("household", Vec::new()).on("pci-0000:03:00.0", Vec::new())
        ]);
        assert_eq!(
            read_capture(&call, 1),
            Err(Failure::InvalidParameter("home".to_owned()))
        );
        let read = read_capture(&capture_call(&[household()]), 1).expect("read");
        assert_eq!(read.len(), 1);
    }

    /// Verifies: REQ-IDS-18. Technique: equivalence. Oracle: specification.
    /// An overlap of every policy is written by the interface's word of it
    /// -- the configuration's, but `bsdRight` in camel case -- and the call
    /// reads back as the network it was written of; one without overlaps
    /// reads as a network of none.
    #[test]
    fn every_policy_of_an_overlap_is_written_by_its_word_and_read_back() {
        let network =
            Policy::ALL
                .into_iter()
                .zip(1_u8..)
                .fold(household(), |network, (policy, host)| {
                    let prefix: Prefix = format!("192.168.1.{host}/32").parse().expect("a prefix");
                    network.with_policy(prefix, policy)
                });
        let call = capture_call(std::slice::from_ref(&network));
        let mut words: Vec<&str> = call.parameters["networks"][0]["overlaps"]
            .as_array()
            .expect("the overlaps")
            .iter()
            .map(|overlap| overlap["policy"].as_str().expect("a word"))
            .collect();
        words.sort_unstable();
        assert_eq!(
            words,
            [
                "bsd", "bsdRight", "first", "last", "linux", "solaris", "windows"
            ]
        );
        let read = read_capture(&call, 1).expect("read");
        assert_eq!(read.get(NetworkId(0)), Some(&network));
        // A network that names no overlaps reads with none.
        let mut bare = capture_call(&[household()]);
        bare.parameters["networks"][0]
            .as_object_mut()
            .expect("a network")
            .remove("overlaps");
        let read = read_capture(&bare, 1).expect("read");
        assert_eq!(read.get(NetworkId(0)), Some(&household()));
    }

    /// Verifies: REQ-IDS-18, REQ-IDS-41. Technique: partition. Oracle:
    /// specification. A network names the router's socket its frames come
    /// by and this machine's own IPv4 addresses on it, none among them,
    /// and reads back as written; one that leaves either out is refused by
    /// it.
    #[test]
    fn a_network_names_its_socket_and_this_machine_s_own_addresses() {
        let read = read_capture(&capture_call(&[household()]), 1).expect("read");
        let network = read.get(NetworkId(0)).expect("the network");
        assert_eq!(network.socket(), "pci-0000:03:00.0");
        assert_eq!(
            network.own(),
            ["192.168.1.1"
                .parse::<std::net::Ipv4Addr>()
                .expect("an address")]
        );
        let apart = household().on("02:00:00:00:00:01", Vec::new());
        let read = read_capture(&capture_call(std::slice::from_ref(&apart)), 1).expect("read");
        assert_eq!(read.get(NetworkId(0)), Some(&apart));
        for field in ["socket", "own"] {
            let mut call = capture_call(&[household()]);
            call.parameters["networks"][0]
                .as_object_mut()
                .expect("a network")
                .remove(field);
            assert_eq!(read_capture(&call, 1), Err(invalid(field)), "{field}");
        }
    }

    /// Verifies: REQ-IDS-41. Technique: partition, boundary. Oracle: the
    /// coordinator's decision of 2026-12-30 22:51 on the review (finding
    /// 3, (a)) and the brief linkcontrolplane2's item 1 (a partner is who
    /// the configuration names): a network says whether this machine
    /// serves it, and where it does its partners, each by its card, six
    /// bytes of two hexadecimal digits apart by colons, and its IPv4
    /// addresses there, at least one; each reads back as written, and a
    /// network that leaves either out, or names a partner otherwise, is
    /// refused by it.
    #[test]
    fn a_network_says_whether_it_is_served_and_its_partners_cards_and_addresses() {
        let partner = Partner {
            card: [0x02, 0, 0, 0, 0xab, 0x02],
            addresses: vec![
                "192.168.1.2".parse().expect("an address"),
                "192.168.1.254".parse().expect("an address"),
            ],
        };
        let served = household().serving(vec![partner.clone()]);
        let read = read_capture(&capture_call(std::slice::from_ref(&served)), 1).expect("read");
        let network = read.get(NetworkId(0)).expect("the network");
        assert!(network.serves());
        assert_eq!(network.partners(), std::slice::from_ref(&partner));
        assert_eq!(
            capture_call(std::slice::from_ref(&served)).parameters["networks"][0]["partners"],
            json!([{ "card": "02:00:00:00:ab:02", "addresses": ["192.168.1.2", "192.168.1.254"] }])
        );
        let joined = read_capture(&capture_call(&[household()]), 1).expect("read");
        assert!(!joined.get(NetworkId(0)).expect("the network").serves());
        for field in ["serves", "partners"] {
            let mut call = capture_call(std::slice::from_ref(&served));
            call.parameters["networks"][0]
                .as_object_mut()
                .expect("a network")
                .remove(field);
            assert_eq!(read_capture(&call, 1), Err(invalid(field)), "{field}");
        }
        let read_with = |written: Value| {
            let mut call = capture_call(std::slice::from_ref(&served));
            call.parameters["networks"][0]["partners"] = json!([written]);
            read_capture(&call, 1)
        };
        for card in [
            "02:00:00:00:ab",
            "02:00:00:00:ab:02:07",
            "02:00:00:00:ab:0g",
            "02:00:00:00:ab:+2",
            "02:00:00:00:ab:002",
            "02-00-00-00-ab-02",
            "",
        ] {
            let written = json!({ "card": card, "addresses": ["192.168.1.2"] });
            assert_eq!(read_with(written), Err(invalid("partners")), "{card}");
        }
        for written in [
            json!("02:00:00:00:ab:02"),
            json!(7),
            json!({ "card": 7, "addresses": ["192.168.1.2"] }),
            json!({ "addresses": ["192.168.1.2"] }),
            json!({ "card": "02:00:00:00:ab:02" }),
            json!({ "card": "02:00:00:00:ab:02", "addresses": [] }),
            json!({ "card": "02:00:00:00:ab:02", "addresses": "192.168.1.2" }),
            json!({ "card": "02:00:00:00:ab:02", "addresses": ["2001:db8::2"] }),
            json!({ "card": "02:00:00:00:ab:02", "addresses": [2] }),
            json!({ "card": "02:00:00:00:ab:02", "addresses": ["192.168.1.2"], "vrid": 7 }),
        ] {
            assert_eq!(
                read_with(written.clone()),
                Err(invalid("partners")),
                "{written:?}"
            );
        }
        let upper =
            json!({ "card": "02:00:00:00:AB:02", "addresses": ["192.168.1.2", "192.168.1.254"] });
        assert_eq!(
            read_with(upper)
                .expect("read")
                .get(NetworkId(0))
                .map(Network::partners),
            Some(&[partner][..])
        );
    }

    /// Verifies: REQ-IDS-18. Technique: partition. Oracle: specification.
    /// Each part of a call that does not read refuses it, by the method or
    /// by the parameter it is in.
    #[test]
    fn a_call_that_does_not_read_is_refused_by_the_parameter_it_is_in() {
        let good = || capture_call(&[household()]);
        let written = good().parameters["networks"][0].clone();
        let of = |networks: Value| {
            let mut call = good();
            call.parameters.insert("networks".to_owned(), networks);
            call
        };
        let changed = |key: &str, value: Value| {
            let mut network = written.clone();
            network[key] = value;
            of(Value::Array(vec![network]))
        };
        let mut unknown = good();
        unknown
            .parameters
            .insert("interfaces".to_owned(), json!([]));
        let mut none = good();
        none.parameters.remove("networks");
        let cases = [
            (
                Call {
                    method: "org.example.Other.Capture".to_owned(),
                    ..good()
                },
                Failure::MethodNotFound("org.example.Other.Capture".to_owned()),
            ),
            (unknown, invalid("interfaces")),
            (none, invalid("networks")),
            (of(json!("household")), invalid("networks")),
            (of(json!(["household"])), invalid("networks")),
            (changed("colour", json!("blue")), invalid("networks")),
            (changed("name", json!("")), invalid("name")),
            (changed("home", json!(["192.168.1.0/33"])), invalid("home")),
            (changed("overlaps", json!("none")), invalid("overlaps")),
            (changed("socket", json!("")), invalid("socket")),
            (changed("socket", json!(7)), invalid("socket")),
            (changed("own", json!("192.168.1.1")), invalid("own")),
            (changed("own", json!(["2001:db8::1"])), invalid("own")),
            (changed("own", json!([1])), invalid("own")),
            (changed("serves", json!("yes")), invalid("serves")),
            (
                changed("partners", json!("02:00:00:00:00:02")),
                invalid("partners"),
            ),
            // A partner of a network this machine joins.
            (
                changed(
                    "partners",
                    json!([{ "card": "02:00:00:00:00:02", "addresses": ["192.168.1.2"] }]),
                ),
                invalid("partners"),
            ),
            (
                changed(
                    "overlaps",
                    json!([{ "prefix": "192.168.1.7/32", "policy": "bsd-right" }]),
                ),
                invalid("overlaps"),
            ),
            (
                changed(
                    "overlaps",
                    json!([{ "prefix": "nowhere", "policy": "first" }]),
                ),
                invalid("overlaps"),
            ),
        ];
        for (call, failure) in cases {
            assert_eq!(read_capture(&call, 1), Err(failure), "{call:?}");
        }
        let twice = of(Value::Array(vec![written.clone(), written]));
        assert_eq!(read_capture(&twice, 2), Err(invalid("name")));
    }

    /// Verifies: REQ-IDS-18. Technique: example. Oracle: specification.
    /// The counts are answered a network each, in the call's order, and a
    /// refusal by the interface's error with its reason.
    #[test]
    fn the_counts_and_a_refusal_are_answered_by_the_interface_s_words() {
        let counted = Counts {
            network: "household".to_owned(),
            frames: 3,
            bytes: 180,
            cut: 1,
            handed: 4,
            lost: 1,
        };
        let reply = counts(std::slice::from_ref(&counted), true);
        assert!(reply.continues);
        assert_eq!(
            reply.parameters["counts"],
            json!([{
                "network": "household",
                "frames": 3,
                "bytes": 180,
                "cut": 1,
                "handed": 4,
                "lost": 1,
            }])
        );
        let refusal = refused("the socket of network 0 cannot be placed");
        assert_eq!(refusal.error.as_deref(), Some(REFUSED));
        assert_eq!(
            refusal.parameters["reason"],
            json!("the socket of network 0 cannot be placed")
        );
    }
}
