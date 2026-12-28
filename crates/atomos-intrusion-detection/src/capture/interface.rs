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
//! that does not read, a policy of another word, or descriptors of another
//! count than the networks refuse it. Every network the reconciler serves
//! has prefixes of its own; one without would make `HOME_NET` empty, a
//! rule's `$HOME_NET` match nothing and `$EXTERNAL_NET` everything.

use std::collections::BTreeSet;

use atomos_network_plan::Prefix;
use atomos_varlink::message::{Call, Reply};
use atomos_varlink::service::{Failure, Interface};
use serde_json::{Map, Value, json};

use crate::network::{Network, Networks};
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

/// One network of the call, read.
fn network(value: &Value) -> Result<Network, Failure> {
    let Some(fields) = value.as_object() else {
        return Err(invalid("networks"));
    };
    if fields
        .keys()
        .any(|key| !["name", "home", "overlaps"].contains(&key.as_str()))
    {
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
    let mut read = Network::new(name, home);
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
/// has no home prefix or is named twice, none or more than
/// [`MOST_NETWORKS`], or descriptors of another count than the networks.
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
            json!({ "name": network.name(), "home": home, "overlaps": overlaps })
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
    use atomos_varlink::message::Call;
    use atomos_varlink::service::Failure;

    use super::{capture_call, read_capture};
    use crate::network::Network;

    /// The household's network, its home one prefix.
    fn household() -> Network {
        Network::new(
            "household",
            vec!["192.168.1.0/24".parse().expect("a prefix")],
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
        let call = capture_call(&[Network::new("household", Vec::new())]);
        assert_eq!(
            read_capture(&call, 1),
            Err(Failure::InvalidParameter("home".to_owned()))
        );
        let read = read_capture(&capture_call(&[household()]), 1).expect("read");
        assert_eq!(read.len(), 1);
    }
}
