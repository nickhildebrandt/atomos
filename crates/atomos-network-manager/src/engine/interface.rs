// SPDX-License-Identifier: Apache-2.0

//! The engine's interface, `de.ts13.atomos.NetworkManager.Engine` (its
//! description is `data/de.ts13.atomos.NetworkManager.Engine.varlink`):
//! the one call `Serve` the reconciler makes on each connection, read into
//! a [`Serve`], and the facts the engine answers it with, written.
//!
//! The call comes from the reconciler, the one peer an engine's connection
//! has (`SocketUser=` of the engines' socket, mode 0600), and is read
//! strictly all the same: a parameter the method does not take, a slot
//! named twice, a link's name the plan could not hold, or descriptors of
//! another count than the slots refuse it.

use std::collections::BTreeSet;

use atomos_json::{Map, Value, json};
use atomos_network_plan::InterfaceName;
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
/// never in the reconciler's runtime directory, which systemd takes away
/// whenever the reconciler stops -- a restart and a watchdog's kill among
/// it -- while the listening socket stays where it was made, so that no
/// engine could be reached again until the socket unit is restarted (the
/// coordinator's ruling on the enginehosting review, 2026-12-26).
pub const SOCKET: &str =
    atomos_namespace::varlink_socket!("atomos-network-manager-engine", "NetworkManager", "Engine");

/// The method the reconciler calls.
pub const SERVE: &str = atomos_namespace::reverse_domain!("NetworkManager", "Engine", "Serve");

/// The error a call that cannot be served as asked is answered with.
pub const REFUSED: &str = atomos_namespace::reverse_domain!("NetworkManager", "Engine", "Refused");

/// The longest call an engine reads, NUL not counted: a link's name and
/// every slot, with room to spare.
pub const LONGEST_CALL: usize = 1024;

/// What the reconciler asks of an engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Serve {
    /// The link it serves.
    pub link: InterfaceName,
    /// The slots of the sockets beside the call, in their order.
    pub slots: Vec<Slot>,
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
        .find(|name| !["link", "slots"].contains(&name.as_str()))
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
    Ok(Serve { link, slots })
}

/// The call the reconciler makes of an engine of `link`, its sockets for
/// `slots` beside it in that order.
#[must_use]
pub fn serve_call(link: &InterfaceName, slots: &[Slot]) -> Call {
    let mut parameters = Map::new();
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

/// The reply that tells `changes`, a stream's reply that more follow.
#[must_use]
pub fn facts(changes: &[Change]) -> Reply {
    let facts = changes
        .iter()
        .map(|change| match change {
            Change::Present(present) => json!({ "neighbour": neighbour(present) }),
            Change::Gone(msap) => json!({ "neighbourGone": key(msap) }),
        })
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
