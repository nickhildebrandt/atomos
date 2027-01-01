// SPDX-License-Identifier: Apache-2.0

//! `atomos-pod-ports`, the plugin chained last in the CNI configuration
//! k3s writes for a cluster member's pods (CNI 1.1.0; roadmap M5.157,
//! attack-r26-1): it holds each pod's port on the pods' bridge to the pod's
//! own hardware and IPv4 address. For each pod it adds one element to the
//! set of the table of the bridge's family that the firewall declares
//! (`atomos_pod_ports_definition`) -- the port's name, the pod's hardware
//! address, its IPv4 address -- over netlink, and writes the element's line
//! of nft into a file of the directory the ruleset includes at its every
//! load, so that a reload of the ruleset puts it back. The firewall's rules
//! on the bridge then pass a frame of a port only from its pod's hardware
//! and IPv4 address.
//!
//! The library is the program's whole run, which its tests link (§5d rule
//! 4): `main` reads the environment and the standard input and prints
//! [`plugin::answered`].
//!
//! - [`environment`]: the command and the attachment the runtime names.
//! - [`request`]: the network configuration on the standard input
//!   ([`request::read`]).
//! - [`attachment`]: an attachment's names, checked, and its file's name.
//! - [`binding`]: the element a previous result binds, and its file.
//! - [`kernel`]: the set and the bridge's ports, as the kernel holds them.
//! - [`directory`]: the attachments' files.
//! - [`plugin`]: the commands, each answered as the runtime reads it.
//!
//! The previous result k3s's chain hands the plugin, and the element it
//! binds to the bridge's port `veth59fa7aa1`, as the kernel names the
//! bridge's ports:
//!
//! ```
//! use atomos_pod_ports::binding::Binding;
//! use atomos_pod_ports::request;
//!
//! let asked = request::read(
//!     br#"{"cniVersion": "1.1.0", "name": "cbr0", "type": "atomos-pod-ports",
//!          "bridge": "cni0", "prevResult": {"cniVersion": "1.1.0",
//!          "interfaces": [{"mac": "6e:21:92:b0:7d:61", "name": "cni0"},
//!                         {"mac": "a2:5f:43:75:70:81", "name": "veth59fa7aa1"},
//!                         {"mac": "c2:0b:28:57:6a:8f", "name": "eth0", "sandbox": "/run/netns/pod-a"}],
//!          "ips": [{"address": "10.42.0.2/24", "gateway": "10.42.0.1", "interface": 2}]}}"#,
//! )?;
//! let previous = asked.previous.expect("a previous result");
//! let bridge = asked.bridge.as_deref().unwrap_or_default();
//! let binding = Binding::of(&previous, bridge, |port| port == "veth59fa7aa1")?;
//! assert_eq!(
//!     binding.line(),
//!     r#"add element bridge atomos pod_ports { "veth59fa7aa1" . c2:0b:28:57:6a:8f . 10.42.0.2 }"#
//! );
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

pub mod attachment;
pub mod binding;
pub mod directory;
pub mod environment;
pub mod kernel;
pub mod plugin;
pub mod request;

/// The seed `name` of the fuzz target `read_cni_request`: a configuration
/// the runtime hands the plugin, which the tests read as what it stands
/// for.
#[cfg(test)]
fn seed(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/../../fuzz/corpus/read_cni_request/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("a seed")
}
