// SPDX-License-Identifier: Apache-2.0

//! The interface `de.ts13.atomos.NetworkManager` (research
//! atomos-network-manager, section 4.7; its description is
//! `data/de.ts13.atomos.NetworkManager.varlink`), and the one reader of what
//! reaches the reconciler on it: [`read`].
//!
//! **The one place a compromised agent meets the privileged process.**
//! Every call is read into a closed, typed [`Request`], every value
//! bounded, before anything acts on it: a message is at most [`LONGEST`]
//! bytes, a call carries at most [`MOST`] facts, elements or networks;
//! addresses are IPv4 (the repository's IPv4-only rule), prefix lengths at
//! most 32, a host name RFC 1123's labels and 253 bytes at most, a cause
//! [`CAUSE`] printable ASCII bytes at most, a set's name what nftables
//! names a set with. A parameter the method does not take, or one of
//! another type, refuses the call with `org.varlink.service.InvalidParameter`
//! naming it; a method the interface does not have, with
//! `MethodNotFound`. Who may ask what is [`crate::scope`]'s, after this.
//!
//! Nothing on this interface changes the machine's configuration (A-10):
//! the facts and the enforcement it takes are run-time state (research
//! section 4.2), and an administrator reaches only `Explain`,
//! `ExplainPacket` and `Snapshot`, which read.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use atomos_ip_address::Prefix;
use atomos_json::{Map, Value};
use atomos_network_plan::InterfaceName;
use atomos_varlink::message::{self, Call, Message};
use atomos_varlink::service::{self, Failure, Interface};

use crate::explain::packet::{FLAGS, Packet, State};
use crate::hosting::reply::{Neighbour, NeighbourKey};
use crate::intended::{Hardware, Lease, LeaseRoute, Served};
use crate::model::{Key, Kind};

/// The interface: its name, atomos's own (decision 0319), and its
/// description, which declares it.
pub const DEFINITION: Interface = Interface::new(
    atomos_namespace::name!("NetworkManager"),
    include_str!(concat!(
        "../data/",
        atomos_namespace::reverse_domain!("NetworkManager"),
        ".varlink"
    )),
);

/// The interface's name.
pub const INTERFACE: &str = DEFINITION.name().word();

/// Its description.
pub const DESCRIPTION: &str = DEFINITION.description();

/// The longest message the reconciler reads, NUL not counted.
pub const LONGEST: usize = 16 * 1024;

/// The most facts, elements or networks one call carries.
pub const MOST: usize = 64;

/// The longest cause of an enforcement element, in bytes.
pub const CAUSE: usize = 256;

/// The longest key `Explain` is asked for, in bytes.
pub const KEY: usize = 256;

/// The error a subscriber that fell behind is sent.
pub const RESYNC_REQUIRED: &str =
    atomos_namespace::reverse_domain!("NetworkManager", "ResyncRequired");

/// The error a request that cannot be made as asked is answered with.
pub const REFUSED: &str = atomos_namespace::reverse_domain!("NetworkManager", "Refused");

/// The error a caller over its limit is answered with.
pub const TOO_MANY: &str = atomos_namespace::reverse_domain!("NetworkManager", "TooMany");

/// A fact an agent learnt (layer F).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fact {
    /// A learnt network's lease, as its link's engine holds it.
    Lease {
        /// The network.
        network: InterfaceName,
        /// The lease.
        lease: Lease,
    },
    /// A learnt network's lease, ended.
    LeaseGone {
        /// The network.
        network: InterfaceName,
    },
    /// A lease a DHCP server of the machine gave.
    ServedLease {
        /// Its network.
        network: InterfaceName,
        /// The address it gives.
        address: Ipv4Addr,
        /// What the model holds of it.
        served: Served,
    },
    /// A lease a DHCP server of the machine gave, ended.
    ServedLeaseGone {
        /// Its network.
        network: InterfaceName,
        /// The address it gave.
        address: Ipv4Addr,
    },
    /// A neighbour a link heard of by LLDP, or told otherwise than before:
    /// told by the link's engine alone, of the link the reconciler served
    /// it for ([`crate::hosting`]). [`read`] takes no such fact: no agent
    /// tells a link's neighbours.
    Neighbour {
        /// The link.
        link: InterfaceName,
        /// The neighbour.
        neighbour: Neighbour,
    },
    /// A neighbour of a link gone: it left, its time to live passed, or
    /// the engine that heard it ended.
    NeighbourGone {
        /// The link.
        link: InterfaceName,
        /// Its key.
        key: NeighbourKey,
    },
}

impl Fact {
    /// The kind of the object it is about.
    #[must_use]
    pub fn kind(&self) -> Kind {
        match self {
            Self::Lease { .. } | Self::LeaseGone { .. } => Kind::Lease,
            Self::ServedLease { .. } | Self::ServedLeaseGone { .. } => Kind::ServedLease,
            Self::Neighbour { .. } | Self::NeighbourGone { .. } => Kind::Neighbour,
        }
    }

    /// What it is about: a lease's network, or the link a neighbour was
    /// heard on.
    #[must_use]
    pub fn subject(&self) -> &InterfaceName {
        match self {
            Self::Lease { network, .. }
            | Self::LeaseGone { network }
            | Self::ServedLease { network, .. }
            | Self::ServedLeaseGone { network, .. } => network,
            Self::Neighbour { link, .. } | Self::NeighbourGone { link, .. } => link,
        }
    }
}

/// An element asked for in one of the firewall's sets, or taken away.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElementRequest {
    /// The set.
    pub set: String,
    /// The addresses, a network's prefix as written.
    pub element: Prefix,
    /// How long it holds, in seconds; none for as long as the machine runs.
    pub timeout: Option<u32>,
    /// Why, as the requester says it.
    pub cause: String,
    /// Whether it is taken away rather than added.
    pub remove: bool,
}

/// A call, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// A call of the service interface, `org.varlink.service`.
    Service(Call),
    /// `Subscribe`: the kinds asked for.
    Subscribe(BTreeSet<Kind>),
    /// `Ingest`: the facts.
    Ingest(Vec<Fact>),
    /// `Enforce`: the elements.
    Enforce(Vec<ElementRequest>),
    /// `Acknowledge`: the generation held.
    Acknowledge(u64),
    /// `Explain`: the object asked about.
    Explain(Key),
    /// `ExplainPacket`: the packet asked about.
    ExplainPacket(Packet),
    /// `Snapshot`: whether the full form is asked for, rather than the
    /// pseudonymised.
    Snapshot {
        /// Whether the full form is asked for.
        full: bool,
    },
    /// `Configured`: the networks asked about.
    Configured(Vec<InterfaceName>),
}

/// A call, read, and how it is to be answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Called {
    /// What it asks.
    pub request: Request,
    /// Whether further replies are wanted.
    pub more: bool,
    /// Whether no reply is wanted.
    pub oneway: bool,
}

atomos_error::error! {
    /// Why a message is no call the interface answers.
    #[derive(Debug)]
    pub enum Error {
        /// It is no Varlink message.
        #[error("the message could not be read")]
        Message(#[source] message::Error),
        /// It is a reply, where calls are answered.
        #[error("a reply came where calls are answered")]
        Reply,
        /// It is a call the interface refuses, with the protocol's error.
        #[error("the call is refused: {0}")]
        Refused(Failure),
    }
}

/// One message, without its NUL, read into the call it is.
///
/// # Errors
///
/// [`Error`], naming what is refused.
pub fn read(input: &[u8]) -> Result<Called, Error> {
    match message::read(input).map_err(Error::Message)? {
        Message::Call(call) => called(&call).map_err(Error::Refused),
        Message::Reply(_) => Err(Error::Reply),
    }
}

/// The parameters of a call, read field by field, each once.
struct Parameters<'a> {
    fields: &'a Map<String, Value>,
}

/// A parameter of another type or out of bounds.
fn invalid(name: &str) -> Failure {
    Failure::InvalidParameter(name.to_owned())
}

impl<'a> Parameters<'a> {
    /// The parameters of `call`, refused where one is not among `known`.
    fn of(call: &'a Call, known: &[&str]) -> Result<Self, Failure> {
        if let Some(unknown) = call
            .parameters
            .keys()
            .find(|name| !known.contains(&name.as_str()))
        {
            return Err(invalid(unknown));
        }
        Ok(Self {
            fields: &call.parameters,
        })
    }

    /// The parameter `name`, which must be there.
    fn required(&self, name: &str) -> Result<&'a Value, Failure> {
        self.fields.get(name).ok_or_else(|| invalid(name))
    }

    /// The list `name`, which must be there, of one value and [`MOST`] at
    /// most: a call that asks for nothing is refused, never waited on.
    fn list(&self, name: &str) -> Result<&'a Vec<Value>, Failure> {
        match self.required(name)? {
            Value::Array(values) if (1..=MOST).contains(&values.len()) => Ok(values),
            _ => Err(invalid(name)),
        }
    }
}

/// The string `value` is, or the parameter `name` refused.
fn string<'a>(value: &'a Value, name: &str) -> Result<&'a str, Failure> {
    value.as_str().ok_or_else(|| invalid(name))
}

/// The fields of an object `value` is, refused where one is not among
/// `known`; null fields count as absent, as the protocol writes `?` ones.
fn fields<'a>(
    value: &'a Value,
    known: &[&str],
    name: &str,
) -> Result<BTreeMap<&'a str, &'a Value>, Failure> {
    let Value::Object(object) = value else {
        return Err(invalid(name));
    };
    let mut kept = BTreeMap::new();
    for (field, value) in object {
        if !known.contains(&field.as_str()) {
            return Err(invalid(name));
        }
        if !value.is_null() {
            kept.insert(field.as_str(), value);
        }
    }
    Ok(kept)
}

/// An interface's name of the plan's spelling.
fn interface_name(value: Option<&&Value>, name: &str) -> Result<InterfaceName, Failure> {
    let word = value
        .and_then(|value| value.as_str())
        .ok_or_else(|| invalid(name))?;
    InterfaceName::try_from(word.to_owned()).map_err(|_| invalid(name))
}

/// An IPv4 address that names one host: one a host may be numbered with
/// ([`atomos_ip_address::assignable`]) -- none of "this network", the
/// loopback, multicast, the reserved block or the broadcast address.
fn host(value: Option<&&Value>, name: &str) -> Result<Ipv4Addr, Failure> {
    let word = value
        .and_then(|value| value.as_str())
        .ok_or_else(|| invalid(name))?;
    let address: Ipv4Addr = word.parse().map_err(|_| invalid(name))?;
    if !atomos_ip_address::assignable(address.into()) {
        return Err(invalid(name));
    }
    Ok(address)
}

/// An IPv4 prefix.
fn prefix(value: Option<&&Value>, name: &str) -> Result<Prefix, Failure> {
    let word = value
        .and_then(|value| value.as_str())
        .ok_or_else(|| invalid(name))?;
    let prefix: Prefix = word.parse().map_err(|_| invalid(name))?;
    match prefix.address() {
        IpAddr::V4(_) => Ok(prefix),
        IpAddr::V6(_) => Err(invalid(name)),
    }
}

/// The routes a lease names but the default, [`MOST`] at most: each to a
/// network written as one -- no host bits, not the default, which is the
/// router's --, through a router or on the link.
fn lease_routes(value: Option<&&Value>, name: &str) -> Result<Vec<LeaseRoute>, Failure> {
    let Some(Value::Array(routes)) = value.copied() else {
        return Err(invalid(name));
    };
    if routes.len() > MOST {
        return Err(invalid(name));
    }
    routes
        .iter()
        .map(|route| {
            let route = fields(route, &["destination", "gateway"], name)?;
            let destination = prefix(route.get("destination"), name)?;
            if destination.length() == 0 || destination.network() != destination {
                return Err(invalid(name));
            }
            let gateway = match route.get("gateway") {
                Some(gateway) => Some(IpAddr::V4(host(Some(gateway), name)?)),
                None => None,
            };
            Ok(LeaseRoute {
                destination,
                gateway,
            })
        })
        .collect()
}

/// A count of seconds a 64-bit integer of the protocol holds.
fn seconds(value: Option<&&Value>, name: &str) -> Result<u64, Failure> {
    value
        .and_then(|value| value.as_u64())
        .filter(|seconds| i64::try_from(*seconds).is_ok())
        .ok_or_else(|| invalid(name))
}

/// Whether `name` is a set's name nftables takes and atomos's ruleset
/// writes: 1 to 64 letters, digits, underscores and dots.
#[must_use]
pub fn is_set_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'.')
}

/// One fact.
fn fact(value: &Value) -> Result<Fact, Failure> {
    let name = "facts";
    let one = fields(
        value,
        &["lease", "leaseGone", "servedLease", "servedLeaseGone"],
        name,
    )?;
    let [(field, value)] = one.into_iter().collect::<Vec<_>>()[..] else {
        return Err(invalid(name));
    };
    match field {
        "lease" => {
            let lease = fields(value, &["network", "address", "router", "routes"], name)?;
            let local = prefix(lease.get("address"), name)?;
            if local.length() == 0 {
                return Err(invalid(name));
            }
            let router = match lease.get("router") {
                Some(router) => Some(IpAddr::V4(host(Some(router), name)?)),
                None => None,
            };
            Ok(Fact::Lease {
                network: interface_name(lease.get("network"), name)?,
                lease: Lease {
                    local,
                    router,
                    routes: lease_routes(lease.get("routes"), name)?,
                },
            })
        }
        "leaseGone" => {
            let gone = fields(value, &["network"], name)?;
            Ok(Fact::LeaseGone {
                network: interface_name(gone.get("network"), name)?,
            })
        }
        "servedLease" => {
            let served = fields(
                value,
                &["network", "address", "hardware", "hostname", "expires"],
                name,
            )?;
            let hardware = served
                .get("hardware")
                .and_then(|value| value.as_str())
                .and_then(|word| word.parse::<Hardware>().ok())
                .ok_or_else(|| invalid(name))?;
            let hostname = match served.get("hostname") {
                Some(value) => {
                    let word = string(value, name)?;
                    if atomos_dns::name::host(word).is_err() {
                        return Err(invalid(name));
                    }
                    Some(word.to_owned())
                }
                None => None,
            };
            Ok(Fact::ServedLease {
                network: interface_name(served.get("network"), name)?,
                address: host(served.get("address"), name)?,
                served: Served {
                    hardware,
                    hostname,
                    expires: seconds(served.get("expires"), name)?,
                },
            })
        }
        _ => {
            let gone = fields(value, &["network", "address"], name)?;
            Ok(Fact::ServedLeaseGone {
                network: interface_name(gone.get("network"), name)?,
                address: host(gone.get("address"), name)?,
            })
        }
    }
}

/// A number of the protocol that fits `T`.
fn small<T: TryFrom<u64>>(value: &Value, name: &str) -> Result<T, Failure> {
    value
        .as_u64()
        .and_then(|number| T::try_from(number).ok())
        .ok_or_else(|| invalid(name))
}

/// An IPv4 address, whatever it names.
fn address(value: Option<&&Value>, name: &str) -> Result<Ipv4Addr, Failure> {
    value
        .and_then(|value| value.as_str())
        .and_then(|word| word.parse().ok())
        .ok_or_else(|| invalid(name))
}

/// The packet `ExplainPacket` asks about: IPv4 addresses, the protocol's
/// number, ports and an ICMP type that fit their fields, the TCP flags by
/// their words each once, a state of the tracker's.
fn packet(value: &Value) -> Result<Packet, Failure> {
    let name = "packet";
    let packet = fields(
        value,
        &[
            "input",
            "output",
            "protocol",
            "source",
            "destination",
            "sourcePort",
            "destinationPort",
            "icmpType",
            "flags",
            "state",
        ],
        name,
    )?;
    let interface = |field: &str| {
        packet
            .get(field)
            .map(|value| interface_name(Some(value), name))
            .transpose()
    };
    let number = |field: &str| {
        packet
            .get(field)
            .map(|value| small::<u16>(value, name))
            .transpose()
    };
    let flags = match packet.get("flags") {
        Some(Value::Array(words)) if words.len() <= FLAGS.len() => {
            let mut bits = 0_u8;
            for word in words {
                let bit = word
                    .as_str()
                    .and_then(|word| FLAGS.iter().position(|flag| *flag == word))
                    .map(|place| 1_u8 << place)
                    .filter(|bit| bits & bit == 0)
                    .ok_or_else(|| invalid(name))?;
                bits |= bit;
            }
            Some(bits)
        }
        Some(_) => return Err(invalid(name)),
        None => None,
    };
    let state = match packet.get("state") {
        Some(value) => value
            .as_str()
            .and_then(|word| State::ALL.into_iter().find(|state| state.word() == word))
            .ok_or_else(|| invalid(name))?,
        None => State::New,
    };
    Ok(Packet {
        input: interface("input")?,
        output: interface("output")?,
        protocol: small(packet.get("protocol").ok_or_else(|| invalid(name))?, name)?,
        source: address(packet.get("source"), name)?,
        destination: address(packet.get("destination"), name)?,
        source_port: number("sourcePort")?,
        destination_port: number("destinationPort")?,
        icmp_type: packet
            .get("icmpType")
            .map(|value| small::<u8>(value, name))
            .transpose()?,
        flags,
        state,
    })
}

/// One element asked for.
fn element(value: &Value) -> Result<ElementRequest, Failure> {
    let name = "elements";
    let element = fields(
        value,
        &["set", "element", "timeout", "cause", "remove"],
        name,
    )?;
    let set = element
        .get("set")
        .and_then(|value| value.as_str())
        .filter(|set| is_set_name(set))
        .ok_or_else(|| invalid(name))?;
    let addresses = prefix(element.get("element"), name)?;
    // A prefix as its network writes it: the addresses are the prefix's,
    // and one element is never written two ways.
    if addresses.network() != addresses {
        return Err(invalid(name));
    }
    let timeout = match element.get("timeout") {
        Some(value) => Some(
            value
                .as_u64()
                .and_then(|seconds| u32::try_from(seconds).ok())
                .filter(|seconds| *seconds > 0)
                .ok_or_else(|| invalid(name))?,
        ),
        None => None,
    };
    let cause = element
        .get("cause")
        .and_then(|value| value.as_str())
        .filter(|cause| {
            !cause.is_empty()
                && cause.len() <= CAUSE
                && cause
                    .bytes()
                    .all(|byte| byte == b' ' || byte.is_ascii_graphic())
        })
        .ok_or_else(|| invalid(name))?;
    let remove = match element.get("remove") {
        Some(value) => value.as_bool().ok_or_else(|| invalid(name))?,
        None => false,
    };
    Ok(ElementRequest {
        set: set.to_owned(),
        element: addresses,
        timeout,
        cause: cause.to_owned(),
        remove,
    })
}

/// A call, read into the request it is.
///
/// # Errors
///
/// The service interface's [`Failure`]: `InterfaceNotFound`,
/// `MethodNotFound`, `InvalidParameter`.
pub fn called(call: &Call) -> Result<Called, Failure> {
    if call.upgrade {
        return Err(invalid("upgrade"));
    }
    // A stream to a call that wants no reply is no protocol's (sd-varlink
    // refuses it too).
    if call.oneway && call.more {
        return Err(invalid("more"));
    }
    let (interface, method) =
        message::split(&call.method).ok_or_else(|| Failure::MethodNotFound(call.method.clone()))?;
    let request = if interface == service::INTERFACE {
        Request::Service(call.clone())
    } else if interface != INTERFACE {
        return Err(Failure::InterfaceNotFound(interface.to_owned()));
    } else {
        request(call, method)?
    };
    Ok(Called {
        request,
        more: call.more,
        oneway: call.oneway,
    })
}

/// A call of the interface's method `method`, read.
fn request(call: &Call, method: &str) -> Result<Request, Failure> {
    match method {
        "Subscribe" => {
            let parameters = Parameters::of(call, &["kinds"])?;
            let kinds = parameters
                .list("kinds")?
                .iter()
                .map(|kind| {
                    kind.as_str()
                        .and_then(|word| word.parse::<Kind>().ok())
                        .ok_or_else(|| invalid("kinds"))
                })
                .collect::<Result<BTreeSet<_>, _>>()?;
            Ok(Request::Subscribe(kinds))
        }
        "Ingest" => {
            let parameters = Parameters::of(call, &["facts"])?;
            Ok(Request::Ingest(
                parameters
                    .list("facts")?
                    .iter()
                    .map(fact)
                    .collect::<Result<_, _>>()?,
            ))
        }
        "Enforce" => {
            let parameters = Parameters::of(call, &["elements"])?;
            Ok(Request::Enforce(
                parameters
                    .list("elements")?
                    .iter()
                    .map(element)
                    .collect::<Result<_, _>>()?,
            ))
        }
        "Acknowledge" => {
            let parameters = Parameters::of(call, &["generation"])?;
            let generation = parameters.required("generation")?;
            Ok(Request::Acknowledge(seconds(
                Some(&generation),
                "generation",
            )?))
        }
        "Explain" => {
            let parameters = Parameters::of(call, &["kind", "key"])?;
            let kind = string(parameters.required("kind")?, "kind")?
                .parse::<Kind>()
                .map_err(|_| invalid("kind"))?;
            let key = string(parameters.required("key")?, "key")?;
            if key.len() > KEY {
                return Err(invalid("key"));
            }
            Ok(Request::Explain((kind, key.to_owned())))
        }
        "ExplainPacket" => {
            let parameters = Parameters::of(call, &["packet"])?;
            Ok(Request::ExplainPacket(packet(
                parameters.required("packet")?,
            )?))
        }
        "Snapshot" => {
            let parameters = Parameters::of(call, &["full"])?;
            let full = match parameters
                .fields
                .get("full")
                .filter(|value| !value.is_null())
            {
                Some(value) => value.as_bool().ok_or_else(|| invalid("full"))?,
                None => false,
            };
            Ok(Request::Snapshot { full })
        }
        "Configured" => {
            let parameters = Parameters::of(call, &["networks"])?;
            Ok(Request::Configured(
                parameters
                    .list("networks")?
                    .iter()
                    .map(|network| interface_name(Some(&network), "networks"))
                    .collect::<Result<_, _>>()?,
            ))
        }
        _ => Err(Failure::MethodNotFound(call.method.clone())),
    }
}
