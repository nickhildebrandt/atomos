// SPDX-License-Identifier: Apache-2.0

//! The plugin's network configuration, as the runtime hands it on the
//! standard input (CNI 1.1.0, "Section 1: Network configuration format"
//! and "Section 3: Execution of Network Configurations"), read by the
//! workspace's one JSON ([`read`]): the version of CNI it is written in,
//! the plugin's own key `bridge` -- the pods' bridge, whose ports the
//! plugin holds --, the result of the plugins before it in the chain
//! (`prevResult`), kept as it was given, and for `GC` every attachment the
//! runtime still holds (`cni.dev/valid-attachments`). Every other key is
//! passed over, as CNI asks of a plugin. A configuration longer than
//! [`LONGEST`] is refused before it is read.

use serde::Deserialize;

use crate::attachment::{self, Attachment};

/// The versions of CNI the plugin speaks, the oldest first.
pub const SUPPORTED: [&str; 2] = ["1.0.0", "1.1.0"];

/// The newest of them: the version an answer is written in where the
/// configuration names none the plugin speaks.
pub const NEWEST: &str = "1.1.0";

/// The longest configuration read: a chain's whole, its previous result
/// with every interface and address, is a few kilobytes.
pub const LONGEST: usize = 1024 * 1024;

/// Why the configuration cannot be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// It is longer than [`LONGEST`].
    #[error("the network configuration is longer than 1 MiB")]
    Long,
    /// It is no JSON of a configuration: not JSON, or without its version,
    /// or a key of the plugin's of another type.
    #[error("the network configuration could not be decoded")]
    Undecodable(#[source] atomos_json::Error),
    /// It is written in a version of CNI the plugin does not speak.
    #[error("the network configuration's CNI version is none of 1.0.0 and 1.1.0")]
    Version,
    /// Its `bridge` is no interface's name.
    #[error("the network configuration's bridge is no interface's name")]
    Bridge,
    /// A valid attachment names no attachment.
    #[error("a valid attachment of the network configuration names none")]
    Attachment(#[source] attachment::Refusal),
}

/// The configuration, read.
#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    /// The version of CNI it is written in: one of [`SUPPORTED`].
    pub version: String,
    /// The pods' bridge, an interface's name, where it is said.
    pub bridge: Option<String>,
    /// The result of the plugins before this one, as it was given.
    pub previous: Option<atomos_json::Value>,
    /// The attachments the runtime still holds, where it says them (`GC`).
    pub valid: Option<Vec<Attachment>>,
}

/// The configuration as its text says it.
#[derive(Debug, Deserialize)]
struct Said {
    #[serde(rename = "cniVersion")]
    version: String,
    #[serde(default)]
    bridge: Option<String>,
    #[serde(default, rename = "prevResult")]
    previous: Option<atomos_json::Value>,
    #[serde(default, rename = "cni.dev/valid-attachments")]
    valid: Option<Vec<Attached>>,
}

/// One attachment of `cni.dev/valid-attachments`.
#[derive(Debug, Deserialize)]
struct Attached {
    #[serde(rename = "containerID")]
    container: String,
    #[serde(rename = "ifname")]
    interface: String,
}

/// The configuration `input` says.
///
/// # Errors
///
/// [`Error`]: too long, no JSON of a configuration, a version the plugin
/// does not speak, a bridge or a valid attachment that names none.
pub fn read(input: &[u8]) -> Result<Request, Error> {
    if input.len() > LONGEST {
        return Err(Error::Long);
    }
    let said: Said = atomos_json::from_slice(input).map_err(Error::Undecodable)?;
    if !SUPPORTED.contains(&said.version.as_str()) {
        return Err(Error::Version);
    }
    if said
        .bridge
        .as_deref()
        .is_some_and(|bridge| !attachment::is_interface(bridge))
    {
        return Err(Error::Bridge);
    }
    let valid = said
        .valid
        .map(|valid| {
            valid
                .iter()
                .map(|attached| Attachment::new(&attached.container, &attached.interface))
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()
        .map_err(Error::Attachment)?;
    Ok(Request {
        version: said.version,
        bridge: said.bridge,
        previous: said.previous,
        valid,
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{Just, any, prop_oneof, proptest};
    use proptest::strategy::Strategy;

    use super::{Error, LONGEST, NEWEST, SUPPORTED, read};
    use crate::attachment::{Attachment, Refusal};

    /// Verifies: REQ-FIREWALL-234. Technique: partition. Oracle: specification.
    /// Decided by: CNI 1.1.0's configuration and the lab's measured one. The
    /// lab's configuration -- the fuzz target's seed `added.json`, what k3s
    /// v1.37.4+k3s1 hands the chain's last plugin at `ADD`, flannel's bridge
    /// before it -- is read with its version, bridge and previous result as
    /// given, its other keys passed over; `GC`'s valid attachments -- the seed
    /// `collected.json` -- are read as attachments; a configuration with
    /// nothing but its version reads as one.
    #[test]
    fn the_lab_s_configuration_is_read_with_the_keys_the_plugin_uses() {
        let read_added = read(&crate::seed("added.json")).expect("read");
        assert_eq!(read_added.version, "1.1.0");
        assert_eq!(read_added.bridge.as_deref(), Some("cni0"));
        let previous = read_added.previous.expect("a previous result");
        assert_eq!(previous["ips"][0]["address"], "10.42.0.2/24");
        assert_eq!(read_added.valid, None);
        let collected = read(&crate::seed("collected.json")).expect("read");
        assert_eq!(
            collected.valid,
            Some(vec![
                Attachment::new("4f1c0e9a", "eth0").expect("valid"),
                Attachment::new("77ab01c2", "eth0").expect("valid"),
            ])
        );
        assert_eq!(collected.bridge.as_deref(), Some("cni0"));
        assert_eq!(collected.previous, None);
        let versioned = read(br#"{"cniVersion": "1.0.0"}"#).expect("read");
        assert_eq!((versioned.bridge, versioned.valid), (None, None));
        assert_eq!(SUPPORTED, ["1.0.0", "1.1.0"]);
        assert_eq!(NEWEST, SUPPORTED[1]);
    }

    /// Verifies: REQ-FIREWALL-234. Technique: partition. Oracle: specification.
    /// Decided by: CNI 1.1.0's error codes 1, 6 and 7. What is no configuration
    /// is refused by what it lacks: no JSON, no version, a version the plugin
    /// does not speak, a bridge that is no interface's name or of another type,
    /// an attachment that names none, and a text past the bound.
    #[test]
    fn what_is_no_configuration_is_refused_by_what_it_lacks() {
        for undecodable in [
            &b"not json"[..],
            br#"{"bridge": "cni0"}"#,
            br#"{"cniVersion": 1}"#,
            br#"{"cniVersion": "1.1.0", "bridge": 7}"#,
            br#"{"cniVersion": "1.1.0", "cni.dev/valid-attachments": [{"containerID": "a"}]}"#,
            br"[]",
        ] {
            assert!(
                matches!(read(undecodable), Err(Error::Undecodable(_))),
                "{}",
                String::from_utf8_lossy(undecodable)
            );
        }
        for version in ["0.4.0", "1.2.0", ""] {
            let text = format!(r#"{{"cniVersion": "{version}"}}"#);
            assert!(
                matches!(read(text.as_bytes()), Err(Error::Version)),
                "{version}"
            );
        }
        assert!(matches!(
            read(br#"{"cniVersion": "1.1.0", "bridge": "cni/0"}"#),
            Err(Error::Bridge)
        ));
        assert!(matches!(
            read(br#"{"cniVersion": "1.1.0", "cni.dev/valid-attachments": [{"containerID": "../a", "ifname": "eth0"}]}"#),
            Err(Error::Attachment(Refusal::Container))
        ));
        let mut long = br#"{"cniVersion": "1.1.0", "name": ""#.to_vec();
        long.resize(LONGEST, b'a');
        long.extend(br#""}"#);
        assert!(matches!(read(&long), Err(Error::Long)));
        for error in [
            Error::Long,
            Error::Version,
            Error::Bridge,
            Error::Attachment(Refusal::Interface),
        ] {
            assert_ne!(atomos_error::said(&error), "");
        }
    }

    /// A JSON value of any shape, to three levels: what a runtime or a
    /// fault may hand where a key of the plugin's stands.
    fn value() -> impl Strategy<Value = String> {
        let leaf = prop_oneof![
            Just("null".to_owned()),
            any::<bool>().prop_map(|truth| truth.to_string()),
            any::<i64>().prop_map(|number| number.to_string()),
            "[a-z0-9/._:-]{0,12}".prop_map(|text| format!("\"{text}\"")),
        ];
        leaf.prop_recursive(3, 24, 4, |inner| {
            prop_oneof![
                proptest::collection::vec(inner.clone(), 0..4)
                    .prop_map(|items| format!("[{}]", items.join(","))),
                proptest::collection::vec(
                    (
                        prop_oneof![
                            Just("cniVersion".to_owned()),
                            Just("bridge".to_owned()),
                            Just("prevResult".to_owned()),
                            Just("cni.dev/valid-attachments".to_owned()),
                            Just("containerID".to_owned()),
                            Just("ifname".to_owned()),
                            "[a-z]{1,6}",
                        ],
                        inner
                    ),
                    0..5
                )
                .prop_map(|members| {
                    let members = members
                        .iter()
                        .map(|(key, value)| format!("\"{key}\":{value}"))
                        .collect::<Vec<_>>();
                    format!("{{{}}}", members.join(","))
                }),
            ]
        })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-FIREWALL-234. Technique: property. Oracle: invariant.
        /// Property: any JSON of any shape under the plugin's keys, and any
        /// bytes at all, are read as a configuration or refused, never a panic;
        /// one that is read speaks a version the plugin speaks, and its bridge
        /// and attachments are names.
        #[test]
        fn any_json_or_bytes_are_read_as_a_configuration_or_refused(
            version in prop_oneof![Just("1.1.0".to_owned()), Just("1.0.0".to_owned()), "[0-9.]{0,6}"],
            bridge in value(),
            previous in value(),
            valid in value(),
            whole in value(),
            bytes in proptest::collection::vec(any::<u8>(), 0..256),
        ) {
            let text = format!(
                r#"{{"cniVersion":"{version}","bridge":{bridge},"prevResult":{previous},"cni.dev/valid-attachments":{valid}}}"#
            );
            for input in [text.as_bytes(), whole.as_bytes(), &bytes] {
                if let Ok(request) = read(input) {
                    assert!(SUPPORTED.contains(&request.version.as_str()));
                    assert!(request.bridge.as_deref().is_none_or(crate::attachment::is_interface));
                }
            }
        }
    }
}
