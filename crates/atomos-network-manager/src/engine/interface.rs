// SPDX-License-Identifier: Apache-2.0

//! The engine's interface, `de.ts13.atomos.NetworkManager.Engine` (its
//! description is `data/de.ts13.atomos.NetworkManager.Engine.varlink`):
//! the call `Serve` the reconciler makes on each connection, read into a
//! [`Serve`], and the facts the engine answers it with, written. A
//! connection carries that one call (decision 0139): a line's renewal and
//! hang-up come as calls of their own with their callers (roadmap M21.33,
//! a reload of the plan).
//!
//! The call comes from the reconciler, the one peer an engine's connection
//! has (`SocketUser=` of the engines' socket, mode 0600), and is read
//! strictly all the same: a parameter the method does not take, a slot
//! named twice, a link's name the plan could not hold, descriptors of
//! another count than the slots, or a line without its three slots or its
//! slots without a line refuse it.

use std::collections::BTreeSet;

use atomos_json::{Map, Value, json};
use atomos_network_plan::{Authentication, InterfaceName, SecretReference};
use atomos_network_pppoe::{Established, Fact, LeftBehind};
use atomos_pppoe::session::Id;
use atomos_varlink::message::{Call, Reply};
use atomos_varlink::service::{Failure, Interface};

use super::lldp::{Capabilities, ChassisSubtype, Msap, Neighbour, PortSubtype};
use super::neighbours::Change;
use super::slot::Slot;

/// The interface: its name, atomos's own (decision 0319), and its
/// description, which declares it.
pub const DEFINITION: Interface = Interface::new(
    atomos_namespace::name!("NetworkManager", "Engine"),
    include_str!(concat!(
        "../../data/",
        atomos_namespace::reverse_domain!("NetworkManager", "Engine"),
        ".varlink"
    )),
);

/// The engines' socket, which systemd listens on for the reconciler, in a
/// directory of the socket unit's own (`atomos-network-manager-engine`):
/// never in a runtime directory of the reconciler's, which systemd would
/// take away whenever the reconciler stops -- a restart and a watchdog's kill among
/// it -- while the listening socket stays where it was made, so that no
/// engine could be reached again until the socket unit is restarted (the
/// coordinator's ruling on the enginehosting review, 2026-12-26).
pub const SOCKET: &str =
    atomos_namespace::varlink_socket!("atomos-network-manager-engine", "NetworkManager", "Engine");

/// The method the reconciler calls.
pub const SERVE: &str = atomos_namespace::reverse_domain!("NetworkManager", "Engine", "Serve");

/// The error a call that cannot be served as asked is answered with.
pub const REFUSED: &str = atomos_namespace::reverse_domain!("NetworkManager", "Engine", "Refused");

/// The longest call an engine reads, NUL not counted: a link's name, every
/// slot and a line -- an account of 255 bytes, each escaped to six at most,
/// a session's concentrator's name of [`super::sessions::LONGEST_TEXT`] --,
/// with room to spare.
pub const LONGEST_CALL: usize = 4096;

/// What the reconciler asks of an engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Serve {
    /// The link it serves.
    pub link: InterfaceName,
    /// The slots of the sockets beside the call, in their order.
    pub slots: Vec<Slot>,
    /// The PPPoE line it dials over the link, where one is dialled.
    pub line: Option<Line>,
}

/// A PPPoE line an engine dials (decision 0145): what the plan says of its
/// session, and what the reconciler keeps of the line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// The network the session is.
    pub network: InterfaceName,
    /// The card's hardware address.
    pub hardware: [u8; 6],
    /// The account the provider issued.
    pub account: String,
    /// The credential its password is in: a file of the engine's
    /// credentials directory, read before the engine is confined, so that
    /// the password never crosses the connection.
    pub password: SecretReference,
    /// The methods the session admits (A-7, Q-547's answer).
    pub authentication: Authentication,
    /// Whether a payload of 1500 is offered (RFC 4638): the card carries
    /// 1508 bytes, and the line never refused it.
    pub larger_payload: bool,
    /// The concentrator that carried IP last (quirk Q-1).
    pub preferred: Option<[u8; 6]>,
    /// The session the kernel still carries, taken up in place of a dial
    /// (decision 0145, item 5).
    pub resumed: Option<Established>,
    /// The session a machine left behind, ended before the first dial
    /// (quirk Q-6).
    pub left_behind: Option<LeftBehind>,
}

/// A parameter refused.
fn invalid(name: &str) -> Failure {
    Failure::InvalidParameter(name.to_owned())
}

/// The call `call`, with `handed` descriptors beside it, read.
///
/// # Errors
///
/// The service interface's [`Failure`]: `MethodNotFound` for another
/// method, `InvalidParameter` for a parameter not taken, a call that wants
/// no stream of replies, a link's name the plan could not hold, a word no
/// slot has, a slot named twice, or descriptors of another count than the
/// slots.
pub fn read_serve(call: &Call, handed: usize) -> Result<Serve, Failure> {
    if call.method != SERVE {
        return Err(Failure::MethodNotFound(call.method.clone()));
    }
    if !call.more || call.oneway || call.upgrade {
        return Err(invalid("more"));
    }
    if let Some(unknown) = call
        .parameters
        .keys()
        .find(|name| !["link", "slots", "line"].contains(&name.as_str()))
    {
        return Err(invalid(unknown));
    }
    let link = call
        .parameters
        .get("link")
        .and_then(Value::as_str)
        .and_then(|word| InterfaceName::try_from(word.to_owned()).ok())
        .ok_or_else(|| invalid("link"))?;
    let Some(Value::Array(words)) = call.parameters.get("slots") else {
        return Err(invalid("slots"));
    };
    let slots = words
        .iter()
        .map(|word| {
            word.as_str()
                .and_then(|word| word.parse::<Slot>().ok())
                .ok_or_else(|| invalid("slots"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let distinct: BTreeSet<Slot> = slots.iter().copied().collect();
    if slots.is_empty() || distinct.len() != slots.len() || slots.len() != handed {
        return Err(invalid("slots"));
    }
    let dialled = call.parameters.get("line").map(read_line).transpose()?;
    let lined = Slot::LINE
        .iter()
        .filter(|slot| distinct.contains(slot))
        .count();
    if lined
        != if dialled.is_some() {
            Slot::LINE.len()
        } else {
            0
        }
    {
        return Err(invalid("line"));
    }
    Ok(Serve {
        link,
        slots,
        line: dialled,
    })
}

/// A card's hardware address, as the interface says it: six octets in
/// lower-case hexadecimal.
fn read_hardware(value: Option<&Value>) -> Option<[u8; 6]> {
    value
        .and_then(Value::as_str)
        .filter(|told| {
            told.bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
        .and_then(|told| atomos_hexadecimal::decode::<Vec<u8>>(told).ok())
        .and_then(|octets| <[u8; 6]>::try_from(octets).ok())
}

/// A line's parameter, read strictly.
fn read_line(value: &Value) -> Result<Line, Failure> {
    const REQUIRED: [&str; 6] = [
        "network",
        "hardware",
        "account",
        "password",
        "authentication",
        "largerPayload",
    ];
    const OPTIONAL: [&str; 3] = ["preferred", "resumed", "leftBehind"];
    let line = value.as_object().ok_or_else(|| invalid("line"))?;
    let known = line
        .keys()
        .all(|key| REQUIRED.contains(&key.as_str()) || OPTIONAL.contains(&key.as_str()));
    if !known || !REQUIRED.iter().all(|field| line.contains_key(*field)) {
        return Err(invalid("line"));
    }
    let text = |name: &str| line.get(name).and_then(Value::as_str).map(str::to_owned);
    let resumed = line
        .get("resumed")
        .map(|resumed| {
            let mut fact = Map::new();
            fact.insert("discovered".to_owned(), resumed.clone());
            match super::sessions::read(&Value::Object(fact)) {
                Ok(Fact::Discovered(established)) => Ok(established),
                _ => Err(invalid("line.resumed")),
            }
        })
        .transpose()?;
    let left_behind = line
        .get("leftBehind")
        .map(|left| {
            let left = left.as_object().ok_or_else(|| invalid("line.leftBehind"))?;
            let session = left
                .get("session")
                .and_then(Value::as_u64)
                .and_then(|session| u16::try_from(session).ok())
                .and_then(Id::new);
            match (session, read_hardware(left.get("concentrator")), left.len()) {
                (Some(session), Some(concentrator), 2) => Ok(LeftBehind {
                    session,
                    concentrator,
                }),
                _ => Err(invalid("line.leftBehind")),
            }
        })
        .transpose()?;
    Ok(Line {
        network: text("network")
            .and_then(|word| InterfaceName::try_from(word).ok())
            .ok_or_else(|| invalid("line.network"))?,
        hardware: read_hardware(line.get("hardware")).ok_or_else(|| invalid("line.hardware"))?,
        account: text("account")
            .filter(|account| account.len() <= atomos_pppoe::ppp::pap::LONGEST)
            .ok_or_else(|| invalid("line.account"))?,
        password: text("password")
            .and_then(|word| SecretReference::try_from(word).ok())
            .ok_or_else(|| invalid("line.password"))?,
        authentication: text("authentication")
            .and_then(|word| Authentication::from_word(&word).ok())
            .ok_or_else(|| invalid("line.authentication"))?,
        larger_payload: line
            .get("largerPayload")
            .and_then(Value::as_bool)
            .ok_or_else(|| invalid("line.largerPayload"))?,
        preferred: line
            .get("preferred")
            .map(|preferred| {
                read_hardware(Some(preferred)).ok_or_else(|| invalid("line.preferred"))
            })
            .transpose()?,
        resumed,
        left_behind,
    })
}

/// `line`, as the call carries it.
fn line_parameter(line: &Line) -> Value {
    let mut fields = Map::new();
    fields.insert(
        "network".to_owned(),
        Value::String(line.network.word().to_owned()),
    );
    fields.insert(
        "hardware".to_owned(),
        Value::String(atomos_hexadecimal::encode(line.hardware)),
    );
    fields.insert("account".to_owned(), Value::String(line.account.clone()));
    fields.insert(
        "password".to_owned(),
        Value::String(line.password.word().to_owned()),
    );
    fields.insert(
        "authentication".to_owned(),
        Value::String(line.authentication.word().to_owned()),
    );
    fields.insert("largerPayload".to_owned(), Value::Bool(line.larger_payload));
    if let Some(preferred) = line.preferred {
        fields.insert(
            "preferred".to_owned(),
            Value::String(atomos_hexadecimal::encode(preferred)),
        );
    }
    if let Some(resumed) = &line.resumed
        && let Value::Object(mut fact) = super::sessions::write(&Fact::Discovered(resumed.clone()))
        && let Some(established) = fact.remove("discovered")
    {
        fields.insert("resumed".to_owned(), established);
    }
    if let Some(left) = line.left_behind {
        fields.insert(
            "leftBehind".to_owned(),
            json!({ "session": left.session.get(), "concentrator": atomos_hexadecimal::encode(left.concentrator) }),
        );
    }
    Value::Object(fields)
}

/// The call the reconciler makes of an engine of `link`, its sockets for
/// `slots` beside it in that order, and the line `dialled`, where it dials
/// one.
#[must_use]
pub fn serve_call(link: &InterfaceName, slots: &[Slot], dialled: Option<&Line>) -> Call {
    let mut parameters = Map::new();
    if let Some(dialled) = dialled {
        parameters.insert("line".to_owned(), line_parameter(dialled));
    }
    parameters.insert("link".to_owned(), Value::String(link.word().to_owned()));
    parameters.insert(
        "slots".to_owned(),
        Value::Array(
            slots
                .iter()
                .map(|slot| Value::String(slot.word().to_owned()))
                .collect(),
        ),
    );
    Call {
        more: true,
        ..Call::new(SERVE, parameters)
    }
}

/// The capabilities' words, in the order of their bits (IEEE 802.1AB-2016,
/// Table 8-4): what the interface says an enabled capability by, and the
/// reconciler reads it by (`crate::hosting::reply`).
pub const CAPABILITY_WORDS: [(u16, &str); 11] = [
    (Capabilities::OTHER, "other"),
    (Capabilities::REPEATER, "repeater"),
    (Capabilities::BRIDGE, "bridge"),
    (Capabilities::ACCESS_POINT, "accessPoint"),
    (Capabilities::ROUTER, "router"),
    (Capabilities::TELEPHONE, "telephone"),
    (Capabilities::CABLE_DEVICE, "cableDevice"),
    (Capabilities::STATION, "station"),
    (Capabilities::CUSTOMER_VLAN, "customerVlan"),
    (Capabilities::SERVICE_VLAN, "serviceVlan"),
    (Capabilities::TWO_PORT_RELAY, "twoPortRelay"),
];

/// The words of a chassis's identifier's subtypes (table 8-2), as the
/// interface's `ChassisSubtype` names them.
pub const CHASSIS_SUBTYPE_WORDS: [(ChassisSubtype, &str); 7] = [
    (ChassisSubtype::ChassisComponent, "chassisComponent"),
    (ChassisSubtype::InterfaceAlias, "interfaceAlias"),
    (ChassisSubtype::PortComponent, "portComponent"),
    (ChassisSubtype::MacAddress, "macAddress"),
    (ChassisSubtype::NetworkAddress, "networkAddress"),
    (ChassisSubtype::InterfaceName, "interfaceName"),
    (ChassisSubtype::LocallyAssigned, "locallyAssigned"),
];

/// The words of a port's identifier's subtypes (table 8-3), as the
/// interface's `PortSubtype` names them.
pub const PORT_SUBTYPE_WORDS: [(PortSubtype, &str); 7] = [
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

/// The words of the capabilities a neighbour has enabled, in the order of
/// their bits.
fn capability_words(capabilities: Capabilities) -> Vec<Value> {
    CAPABILITY_WORDS
        .into_iter()
        .filter(|(bit, _)| capabilities.enabled & bit != 0)
        .map(|(_, word)| Value::String(word.to_owned()))
        .collect()
}

/// The word of `subtype` in `words`, a table that names every one.
fn word_of<T: PartialEq>(words: &[(T, &'static str)], subtype: &T) -> &'static str {
    words
        .iter()
        .find(|(each, _)| each == subtype)
        .map_or("", |(_, word)| word)
}

/// A neighbour's key, as the interface says it: each identifier by its
/// subtype and its octets in hexadecimal, as the standard compares them
/// (clause 6.5). Shown, two keys can read alike -- a MAC address and a
/// locally assigned text that reads as one, an agent circuit's identifier
/// in hexadecimal and a text of the same digits, a text holding a control
/// character, shown in hexadecimal, and a text of those digits --, so the
/// shown forms are told beside the key, never as it.
fn key(msap: &Msap) -> Map<String, Value> {
    let mut key = Map::new();
    key.insert(
        "chassisSubtype".to_owned(),
        Value::String(word_of(&CHASSIS_SUBTYPE_WORDS, &msap.chassis.subtype).to_owned()),
    );
    key.insert(
        "chassisIdentifier".to_owned(),
        Value::String(atomos_hexadecimal::encode(&msap.chassis.value)),
    );
    key.insert(
        "portSubtype".to_owned(),
        Value::String(word_of(&PORT_SUBTYPE_WORDS, &msap.port.subtype).to_owned()),
    );
    key.insert(
        "portIdentifier".to_owned(),
        Value::String(atomos_hexadecimal::encode(&msap.port.value)),
    );
    key
}

/// A neighbour, as the interface says it.
fn neighbour(neighbour: &Neighbour) -> Value {
    let mut fields = key(&neighbour.msap);
    fields.insert(
        "chassis".to_owned(),
        Value::String(neighbour.msap.chassis.to_string()),
    );
    fields.insert(
        "port".to_owned(),
        Value::String(neighbour.msap.port.to_string()),
    );
    fields.insert(
        "timeToLive".to_owned(),
        Value::from(neighbour.time_to_live.get()),
    );
    for (name, text) in [
        ("portDescription", &neighbour.port_description),
        ("systemName", &neighbour.system_name),
        ("systemDescription", &neighbour.system_description),
    ] {
        if let Some(text) = text {
            fields.insert(name.to_owned(), Value::String(text.clone()));
        }
    }
    if let Some(capabilities) = neighbour.capabilities {
        fields.insert(
            "capabilities".to_owned(),
            Value::Array(capability_words(capabilities)),
        );
    }
    fields.insert(
        "managementAddresses".to_owned(),
        Value::Array(
            neighbour
                .management_addresses
                .iter()
                .map(|address| Value::String(address.to_string()))
                .collect(),
        ),
    );
    Value::Object(fields)
}

/// The reply that tells `changes` of the neighbours, a stream's reply that
/// more follow.
#[must_use]
pub fn facts(changes: &[Change]) -> Reply {
    told(changes, &[])
}

/// The reply that tells `changes` of the neighbours and `line` of the
/// line, a stream's reply that more follow.
#[must_use]
pub fn told(changes: &[Change], line: &[Fact]) -> Reply {
    let facts = changes
        .iter()
        .map(|change| match change {
            Change::Present(present) => json!({ "neighbour": neighbour(present) }),
            Change::Gone(msap) => json!({ "neighbourGone": key(msap) }),
        })
        .chain(
            line.iter()
                .map(|fact| json!({ "line": super::sessions::write(fact) })),
        )
        .collect();
    let mut parameters = Map::new();
    parameters.insert("facts".to_owned(), Value::Array(facts));
    Reply {
        continues: true,
        ..Reply::new(parameters)
    }
}

/// The reply that refuses a call, saying `reason`.
#[must_use]
pub fn refused(reason: &str) -> Reply {
    let mut parameters = Map::new();
    parameters.insert("reason".to_owned(), Value::String(reason.to_owned()));
    Reply::failed(REFUSED, parameters)
}
