// SPDX-License-Identifier: Apache-2.0

//! A pod's port bound to its pod: the element of the set [`atomos_pod_ports_definition::SET`]
//! that holds the bridge's port -- the host's end of the pod's wire -- to
//! the pod's hardware and IPv4 address, derived from the result of the
//! plugins before this one (`prevResult`, CNI 1.1.0 "Section 5: Result
//! Types"), and the line of nft that puts it back at every load of the
//! ruleset.
//!
//! **What is taken from the result, and what refuses it.** The port is the
//! one interface outside the pod -- none of a sandbox -- that is not the
//! bridge itself and is a port of the bridge in the kernel; none, or more
//! than one, refuses the result. So the device the `bandwidth` plugin adds
//! to the result where a pod's egress is limited (`bwp...`, its IFB, of no
//! sandbox and no bridge's port) is never taken for the pod's port. The pod's
//! address is the one IPv4 address of `ips` whose interface is one in a
//! sandbox, and its hardware address that interface's: none, or more than
//! one, refuses it, and so does an address that is its own gateway. An
//! address of IPv6 is passed over. The gateway never becomes an element.
//!
//! The key is the set's: the port's name, the hardware address and the
//! IPv4 address (`ifname . ether_addr . ipv4_addr`), as the firewall
//! declares the set ([`key`]). A binding is read back from the file `ADD`
//! wrote ([`Binding::written`]), so that a `DEL` without a previous result
//! takes its element away too.

use std::net::{Ipv4Addr, Ipv6Addr};

use atomos_netlink::nftables::sets::{self, Element, Field, Key, Value};
use serde::Deserialize;

use crate::attachment::{self, Attachment};

/// Why a previous result binds no port.
#[derive(Debug, thiserror::Error)]
pub enum Refusal {
    /// It is no result: not an object, or a list or a member of another
    /// type.
    #[error("the previous result could not be decoded")]
    Undecodable(#[source] atomos_json::Error),
    /// It names no port of the bridge, or more than one.
    #[error("the previous result names {0} ports of the bridge outside the pod, not one")]
    Ports(usize),
    /// Its port's name is no interface's name.
    #[error("the previous result's port is no interface's name")]
    Port,
    /// It names no IPv4 address of an interface in the pod, or more than
    /// one.
    #[error("the previous result names {0} IPv4 addresses of an interface in the pod, not one")]
    Addresses(usize),
    /// An address is no address with its prefix's length.
    #[error("the previous result names an address that is none")]
    Address,
    /// The pod's interface has no hardware address, or one that is none.
    #[error("the pod's interface has no hardware address of six bytes")]
    Hardware,
    /// The pod's address is its own gateway.
    #[error("the pod's address is its gateway's")]
    Gateway,
}

/// A previous result, as the plugin reads it.
#[derive(Debug, Deserialize)]
struct Previous {
    #[serde(default)]
    interfaces: Vec<Interface>,
    #[serde(default)]
    ips: Vec<Ip>,
}

/// An interface of a result.
#[derive(Debug, Deserialize)]
struct Interface {
    name: String,
    #[serde(default)]
    mac: Option<String>,
    #[serde(default)]
    sandbox: Option<String>,
}

impl Interface {
    /// Whether it is in a sandbox, the pod's: a sandbox said and not empty,
    /// as CNI's library leaves an empty one out.
    fn in_the_pod(&self) -> bool {
        self.sandbox
            .as_deref()
            .is_some_and(|sandbox| !sandbox.is_empty())
    }
}

/// An entry of a result's `ips`: an address, its interface and its gateway.
#[derive(Debug, Deserialize)]
struct Ip {
    address: String,
    #[serde(default)]
    interface: Option<usize>,
    #[serde(default)]
    gateway: Option<String>,
}

/// A port bound to its pod.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    port: String,
    hardware: [u8; 6],
    address: Ipv4Addr,
}

impl Binding {
    /// The binding `previous` -- a result -- says of the port on `bridge`,
    /// an interface `is_port` says is a port of the bridge in the kernel.
    ///
    /// # Errors
    ///
    /// [`Refusal`]: no result, no port or several, no IPv4 address of the
    /// pod or several, a hardware address that is none, an address that is
    /// its own gateway.
    pub fn of(
        previous: &atomos_json::Value,
        bridge: &str,
        is_port: impl Fn(&str) -> bool,
    ) -> Result<Self, Refusal> {
        let previous: Previous =
            atomos_json::from_value(previous.clone()).map_err(Refusal::Undecodable)?;
        let ports = previous
            .interfaces
            .iter()
            .filter(|interface| {
                !interface.in_the_pod() && interface.name != bridge && is_port(&interface.name)
            })
            .collect::<Vec<_>>();
        let [port] = ports.as_slice() else {
            return Err(Refusal::Ports(ports.len()));
        };
        if !attachment::is_interface(&port.name) {
            return Err(Refusal::Port);
        }
        let mut found = Vec::new();
        for address in &previous.ips {
            let (text, length) = address.address.split_once('/').ok_or(Refusal::Address)?;
            let length = (!length.is_empty() && length.bytes().all(|digit| digit.is_ascii_digit()))
                .then(|| length.parse::<u8>().ok())
                .flatten()
                .ok_or(Refusal::Address)?;
            match (text.parse::<Ipv4Addr>(), text.parse::<Ipv6Addr>()) {
                (Ok(ipv4), _) if length <= 32 => {
                    let pod = address
                        .interface
                        .and_then(|index| previous.interfaces.get(index))
                        .filter(|interface| interface.in_the_pod());
                    found.extend(pod.map(|interface| (ipv4, interface, address)));
                }
                // An address of IPv6 is passed over.
                (_, Ok(_)) if length <= 128 => {}
                _ => return Err(Refusal::Address),
            }
        }
        let [(ipv4, interface, said)] = found.as_slice() else {
            return Err(Refusal::Addresses(found.len()));
        };
        let hardware = interface
            .mac
            .as_deref()
            .and_then(|mac| Field::Ether.read(mac).ok())
            .and_then(ether_of)
            .ok_or(Refusal::Hardware)?;
        if said
            .gateway
            .as_deref()
            .and_then(|gateway| gateway.parse::<Ipv4Addr>().ok())
            == Some(*ipv4)
        {
            return Err(Refusal::Gateway);
        }
        Ok(Self {
            port: port.name.clone(),
            hardware,
            address: *ipv4,
        })
    }

    /// The binding a file of an attachment holds, read back from the line
    /// [`Binding::line`] wrote there; none where it holds no such line, or
    /// one of a port, hardware address or address that is none.
    #[must_use]
    pub fn written(file: &str) -> Option<Self> {
        let start = format!(
            "add element {} {} {} {{ \"",
            atomos_pod_ports_definition::FAMILY,
            atomos_pod_ports_definition::TABLE,
            atomos_pod_ports_definition::SET
        );
        let rest = file
            .lines()
            .find_map(|line| line.strip_prefix(start.as_str()))?;
        let (port, rest) = rest.split_once("\" . ")?;
        let (hardware, address) = rest.split_once(" . ")?;
        let address = address.strip_suffix(" }")?.parse::<Ipv4Addr>().ok()?;
        let hardware = ether_of(Field::Ether.read(hardware).ok()?)?;
        attachment::is_interface(port).then(|| Self {
            port: port.to_owned(),
            hardware,
            address,
        })
    }

    /// The name of the port: the host's end of the pod's wire.
    #[must_use]
    pub fn port(&self) -> &str {
        &self.port
    }

    /// The pod's hardware address.
    #[must_use]
    pub fn hardware(&self) -> [u8; 6] {
        self.hardware
    }

    /// The pod's IPv4 address.
    #[must_use]
    pub fn address(&self) -> Ipv4Addr {
        self.address
    }

    /// Its element of the set, of the set's [`key`].
    ///
    /// # Errors
    ///
    /// [`sets::Refusal`] for a key or a value `nf_tables` does not hold,
    /// which a port's name checked as an interface's is not.
    pub fn element(&self) -> Result<Element, sets::Refusal> {
        let values = [
            Field::Ifname.read(&self.port)?,
            Value::Ether(self.hardware),
            Value::Ipv4(self.address),
        ];
        Element::of(&key()?, &values)
    }

    /// Its line of nft, which puts its element into the set at every load
    /// of the ruleset ([`atomos_pod_ports_definition::line`]).
    #[must_use]
    pub fn line(&self) -> String {
        atomos_pod_ports_definition::line(&self.port, self.hardware, self.address)
    }

    /// The file of `attachment` that holds it: a line of comment saying
    /// whose it is, then its [`line`](Self::line).
    #[must_use]
    pub fn file(&self, attachment: &Attachment) -> String {
        format!(
            "# Written by {} at the CNI ADD of container {} by its interface {}: its port held to its hardware and IPv4 address.\n{}\n",
            atomos_pod_ports_definition::PLUGIN,
            attachment.container(),
            attachment.interface(),
            self.line()
        )
    }
}

/// The set's key: the port's name, the pod's hardware address and its IPv4
/// address.
///
/// # Errors
///
/// [`sets::Refusal::KeySize`] for a key the kernel's registers do not hold,
/// which these three fields, 28 bytes, are not.
pub fn key() -> Result<Key, sets::Refusal> {
    Key::new(vec![Field::Ifname, Field::Ether, Field::Ipv4])
}

/// The name of the port `element` holds, its key read as the set's; none
/// for an element of another key.
#[must_use]
pub fn port_of(element: &Element) -> Option<Vec<u8>> {
    name_of(key().ok()?.values(&element.key)?.first()?)
}

/// The hardware address `value` is; none for a value of another field.
fn ether_of(value: Value) -> Option<[u8; 6]> {
    match value {
        Value::Ether(hardware) => Some(hardware),
        _ => None,
    }
}

/// The interface's name `value` is; none for a value of another field.
fn name_of(value: &Value) -> Option<Vec<u8>> {
    match value {
        Value::Ifname(name) => Some(name.name().to_vec()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use atomos_netlink::nftables::sets::{Element, Field, Value};

    use super::{Binding, Refusal, ether_of, key, name_of, port_of};
    use crate::attachment::Attachment;

    /// The previous result of the fuzz target's seed `added.json`: the
    /// lab's, flannel's bridge before this plugin.
    fn measured() -> atomos_json::Value {
        crate::request::read(&crate::seed("added.json"))
            .expect("the seed")
            .previous
            .expect("its previous result")
    }

    /// Every interface a port of the bridge, as a test of the derivation
    /// alone asks.
    fn any_port(_: &str) -> bool {
        true
    }

    /// `measured()` with `change` made to it.
    fn changed(change: impl FnOnce(&mut atomos_json::Value)) -> atomos_json::Value {
        let mut previous = measured();
        change(&mut previous);
        previous
    }

    /// Verifies: REQ-FIREWALL-233. Technique: scenario. Oracle: reference.
    /// Decided by: the lab's measured result (k3s v1.37.4+k3s1, CNI 1.1.0). The
    /// lab's result binds the port `veth59fa7aa1` to the pod's hardware address
    /// `c2:0b:28:57:6a:8f` and its address 10.42.0.2 -- never the bridge's, the
    /// port's own or the gateway --; its element is the key's bytes of the
    /// three, and its line and file say them in nft's words.
    #[test]
    fn the_lab_s_result_binds_its_port_to_the_pod_s_hardware_and_address() {
        let binding = Binding::of(&measured(), "cni0", any_port).expect("a binding");
        assert_eq!(binding.port(), "veth59fa7aa1");
        assert_eq!(binding.hardware(), [0xc2, 0x0b, 0x28, 0x57, 0x6a, 0x8f]);
        assert_eq!(binding.address(), Ipv4Addr::new(10, 42, 0, 2));
        let element = binding.element().expect("an element");
        let key = key().expect("the set's key");
        assert_eq!(
            key.values(&element.key),
            Some(vec![
                Field::Ifname.read("veth59fa7aa1").expect("a name"),
                Value::Ether([0xc2, 0x0b, 0x28, 0x57, 0x6a, 0x8f]),
                Value::Ipv4(Ipv4Addr::new(10, 42, 0, 2)),
            ])
        );
        assert_eq!((element.ends, element.timeout), (false, None));
        assert_eq!(port_of(&element), Some(b"veth59fa7aa1".to_vec()));
        assert_eq!(
            binding.line(),
            r#"add element bridge atomos pod_ports { "veth59fa7aa1" . c2:0b:28:57:6a:8f . 10.42.0.2 }"#
        );
        let attachment = Attachment::new("4f1c0e9a", "eth0").expect("an attachment");
        let file = binding.file(&attachment);
        let lines = file.lines().collect::<Vec<_>>();
        assert_eq!(lines.len(), 2);
        assert!(
            lines[0].starts_with("# Written by atomos-pod-ports at the CNI ADD of container 4f1c0e9a by its interface eth0"),
            "{file}"
        );
        assert_eq!(lines[1], binding.line());
        assert!(file.ends_with('\n'));
    }

    /// Verifies: REQ-FIREWALL-233. Technique: partition. Oracle: specification.
    /// Decided by: each refusal of the derivation. A result binds no port where
    /// it names none outside the pod or several, a port of no interface's name,
    /// no IPv4 address of the pod or several -- the fuzz target's seed
    /// `two-addresses.json` among them --, an address that is none, a pod's
    /// interface of no hardware address, an address that is its own gateway, or
    /// is no result.
    #[test]
    fn a_result_that_binds_no_one_port_to_one_address_is_refused() {
        let refused = |previous: &atomos_json::Value| {
            Binding::of(previous, "cni0", any_port).expect_err("refused")
        };
        // No port: the port in the pod; two ports: the bridge another's.
        let none = changed(|previous| previous["interfaces"][1]["sandbox"] = "/run/netns/x".into());
        assert!(matches!(refused(&none), Refusal::Ports(0)));
        assert!(matches!(
            Binding::of(&measured(), "br0", any_port).expect_err("two ports"),
            Refusal::Ports(2)
        ));
        let badly = changed(|previous| previous["interfaces"][1]["name"] = "veth\"x".into());
        assert!(matches!(refused(&badly), Refusal::Port));
        // An address of an interface outside the pod is passed over, and so
        // is one of IPv6: none of the pod's is left.
        let outside = changed(|previous| previous["ips"][0]["interface"] = 1.into());
        assert!(matches!(refused(&outside), Refusal::Addresses(0)));
        let unnamed =
            changed(|previous| previous["ips"][0]["interface"] = atomos_json::Value::Null);
        assert!(matches!(refused(&unnamed), Refusal::Addresses(0)));
        let beyond = changed(|previous| previous["ips"][0]["interface"] = 9.into());
        assert!(matches!(refused(&beyond), Refusal::Addresses(0)));
        let six = changed(|previous| previous["ips"][0]["address"] = "fd00::2/64".into());
        assert!(matches!(refused(&six), Refusal::Addresses(0)));
        let two = crate::request::read(&crate::seed("two-addresses.json"))
            .expect("the seed")
            .previous
            .expect("its previous result");
        assert!(matches!(refused(&two), Refusal::Addresses(2)));
        for address in [
            "10.42.0.2",
            "10.42.0.2/33",
            "10.42.0.2/",
            "10.42.0.2/2a",
            "10.42.0.2/+8",
            "10.42.0.2/999",
            "pod/24",
            "10.42.0/24",
            "fd00::2/129",
        ] {
            let none = changed(|previous| previous["ips"][0]["address"] = address.into());
            assert!(matches!(refused(&none), Refusal::Address), "{address}");
        }
        for mac in [Some("c2:0b:28:57:6a"), Some("pod"), None] {
            let none = changed(|previous| match mac {
                Some(mac) => previous["interfaces"][2]["mac"] = mac.into(),
                None => {
                    previous["interfaces"][2]
                        .as_object_mut()
                        .expect("an interface")
                        .remove("mac");
                }
            });
            assert!(matches!(refused(&none), Refusal::Hardware), "{mac:?}");
        }
        let gateway = changed(|previous| previous["ips"][0]["gateway"] = "10.42.0.2".into());
        assert!(matches!(refused(&gateway), Refusal::Gateway));
        // A sandbox said empty is none, as CNI's library writes it.
        let empty = changed(|previous| previous["interfaces"][2]["sandbox"] = "".into());
        assert!(matches!(refused(&empty), Refusal::Ports(2)));
        for undecodable in [
            atomos_json::Value::from(7),
            changed(|previous| previous["interfaces"] = "eth0".into()),
        ] {
            assert!(matches!(refused(&undecodable), Refusal::Undecodable(_)));
        }
        for refusal in [
            Refusal::Ports(2),
            Refusal::Port,
            Refusal::Addresses(0),
            Refusal::Address,
            Refusal::Hardware,
            Refusal::Gateway,
        ] {
            assert_ne!(atomos_error::said(&refusal), "");
        }
    }

    /// Verifies: REQ-FIREWALL-233. Technique: scenario. Oracle: reference.
    /// Decided by: upstream's `bandwidth` plugin, which appends its IFB device
    /// to the result where a pod's egress is limited (the fuzz target's seed
    /// `bandwidth.json`). The IFB device -- outside the pod, with a hardware
    /// address, no port of the bridge -- is never taken for the pod's port: the
    /// port is the one interface the kernel says is the bridge's; were every
    /// interface a port, the result would name two and be refused.
    #[test]
    fn the_bandwidth_plugin_s_device_is_no_port_of_the_bridge() {
        let request = crate::request::read(&crate::seed("bandwidth.json")).expect("the seed");
        let previous = request.previous.expect("its previous result");
        let binding =
            Binding::of(&previous, "cni0", |name| name == "veth59fa7aa1").expect("a binding");
        assert_eq!(
            binding,
            Binding::of(&measured(), "cni0", any_port).expect("a binding")
        );
        assert!(matches!(
            Binding::of(&previous, "cni0", any_port).expect_err("two ports"),
            Refusal::Ports(2)
        ));
        assert!(matches!(
            Binding::of(&previous, "cni0", |_| false).expect_err("no port"),
            Refusal::Ports(0)
        ));
    }

    /// Verifies: REQ-FIREWALL-234. Technique: partition. Oracle: specification.
    /// Decided by: the line [`Binding::line`] writes. A binding is read back
    /// from the file it was written to; a file of no such line, or a line of a
    /// port, a hardware address or an address that is none, or cut short
    /// anywhere, holds none.
    #[test]
    fn a_binding_is_read_back_from_its_file_and_only_from_its_line() {
        let binding = Binding::of(&measured(), "cni0", any_port).expect("a binding");
        let attachment = Attachment::new("4f1c0e9a", "eth0").expect("an attachment");
        assert_eq!(
            Binding::written(&binding.file(&attachment)),
            Some(binding.clone())
        );
        assert_eq!(Binding::written(&binding.line()), Some(binding));
        let line = r#"add element bridge atomos pod_ports { "veth59fa7aa1" . c2:0b:28:57:6a:8f . 10.42.0.2 }"#;
        for file in [
            String::new(),
            "# a comment\n".to_owned(),
            line.replace("bridge atomos", "inet atomos"),
            line.replace("\" . c2", "\" c2"),
            line.replace("8f . 10", "8f 10"),
            line.replace(" }", ""),
            line.replace("10.42.0.2", "10.42.0.256"),
            line.replace("c2:0b", "c2:0g"),
            line.replace("veth59fa7aa1", "veth/x"),
        ] {
            assert_eq!(Binding::written(&file), None, "{file}");
        }
        assert_eq!(ether_of(Value::Ipv4(Ipv4Addr::new(10, 42, 0, 2))), None);
    }

    /// Verifies: REQ-FIREWALL-233. Technique: partition. Oracle: specification.
    /// Decided by: the set's key. An element of another key names no port.
    #[test]
    fn an_element_of_another_key_names_no_port() {
        let short = Element {
            key: vec![10, 42, 0, 2],
            ends: false,
            timeout: None,
        };
        assert_eq!(port_of(&short), None);
        let mut nameless = Binding::of(&measured(), "cni0", any_port)
            .expect("a binding")
            .element()
            .expect("an element");
        nameless.key[..16].fill(0);
        assert_eq!(port_of(&nameless), None);
        assert_eq!(name_of(&Value::Ipv4(Ipv4Addr::new(10, 42, 0, 2))), None);
    }
}
