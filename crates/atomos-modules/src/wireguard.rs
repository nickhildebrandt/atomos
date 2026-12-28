// SPDX-License-Identifier: Apache-2.0

//! `wireguard` — the devices that may join a network from anywhere
//! (Q-017, Q-132).
//!
//! An access joins a network; it never creates one. Its tunnel is
//! NetworkManager's profile, which the profiles' maker writes beside every
//! other network's -- with its private key left to the keyring, which
//! answers NetworkManager with it, so that no file on the machine holds it
//! (decision 0032). For a network of the VPN's own the tunnel is the network's
//! interface; for a network with a wire it is an interface beside the wire's,
//! with the machine's address on the network, and its peers are the network's
//! clients. Its port is opened on the exposed network by the firewall, which
//! counts the flows a peer starts, and lets the peers beside a wire reach what
//! the wire's clients reach.
//!
//! What this module adds is what the access needs of the machine itself:
//!
//! - **`wg`**, from `wireguard-tools`, which shows what the kernel holds — the
//!   port, the key, each peer and when it last shook hands — and which the
//!   claims ask with.
//! - **Proxy ARP on each wire a tunnel is beside**: a host on the wire asks
//!   for a peer's address as for any neighbour's, and the wire's interface
//!   answers for it -- the peer's route leads through the tunnel, so the
//!   kernel answers for that address and no other on the network. Written
//!   for each wire by name, so that systemd applies the line as the
//!   interface appears.
//!
//! A tunnel's reverse path is not this module's to filter (master prompt
//! §27). The kernel's own filter, `rp_filter`, is off on every interface
//! ([`crate::hardening`]); the firewall ([`crate::firewall`]) filters
//! reverse paths in its early chain, before the connection tracker, by one
//! route lookup
//! ([`atomos_config::filtering`]). It filters strictly on every interface
//! but a tunnel's -- a packet is dropped whose source this machine would not
//! answer through the interface it arrived on; a cluster member's pods' own
//! interfaces are held to its pods' addresses instead -- and loosely on each
//! tunnel's interface ([`Config::tunnels`]), where only a source no route at
//! all leads to is dropped, as what a tunnel carries beside an ordinary
//! network is routed asymmetrically by its nature.
//!
//! A link between sites (Q-274) is one more tunnel: its own interface, named
//! by the link, filtered as loosely, its peer the other end. On an end of one
//! this module adds `ping`, from `iputils-ping`, which the claim that the
//! link carries asks with.

use std::fmt::Write as _;

use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("wireguard");

/// What shows the kernel's `WireGuard` state.
const TOOLS: &str = "wireguard-tools";

/// What asks a link's other end whether the link carries (Q-274), on an end
/// of one.
const PING: &str = "iputils-ping";

/// Where proxy ARP is written: a file of its own beside the hardening's,
/// which says nothing of proxy ARP, applied by `systemd-sysctl` to every
/// interface that exists and again for each one that appears.
const SYSCTL: &str = "/etc/sysctl.d/70-atomos-wireguard.conf";

/// The module.
#[derive(Debug)]
pub struct WireGuard;

impl Module for WireGuard {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        &[systemfile::ID, apt::ID]
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for WireGuard {
    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        // Declared by the first access, or else by the first link between
        // sites (Q-274), whose tunnel is one more.
        let declared = match (config.wireguard.first(), config.links.first()) {
            (Some(first), _) => ("wireguard", at(&first.network)),
            (None, Some(link)) => ("links", link.entered),
            (None, None) => return Ok(Vec::new()),
        };
        let proxied: Vec<&str> = config
            .networks
            .iter()
            .filter(|network| config.beside(network).is_some())
            .map(|network| network.name.value.as_str())
            .collect();
        let packages = packages(!config.links.is_empty());
        Ok(vec![
            apt::installing(
                Step::new(
                    ID,
                    format!("Configure WireGuard: {}", accesses(config).join(", ")),
                    crate::limits::INSTALLS,
                ),
                packages.clone(),
            )
            // Into the key, as whether the machine is an end of a link is no
            // input of its own: the run installs what the step declared.
            .with("packages", packages.join(" "))
            .declared(declared.0, declared.1)
            .writes(Place::path(SYSCTL))
            .with("proxied", proxied.join(" ")),
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let missing = |what: &str| Error::Unsupported {
            module: ID,
            problem: format!(
                "a step with no {what} in it -- not even none of them, which is what the \
                 planner produces where there are none"
            ),
        };
        let proxied = step
            .inputs
            .get("proxied")
            .ok_or_else(|| missing("wires to answer on"))?;
        apt::install(build, &Request::declared(step)?)?;
        systemfile::install(
            build.image,
            &SystemFile {
                path: SYSCTL.to_owned(),
                contents: settings(proxied.split_whitespace()),
                because: "a tunnel beside a wire is answered for on it".to_owned(),
            },
        )
    }
}

/// What is installed: `wg`, and `ping` where the machine is an end of a link.
fn packages(linked: bool) -> Vec<&'static str> {
    if linked {
        vec![TOOLS, PING]
    } else {
        vec![TOOLS]
    }
}

/// Each access as the build log says it: the network it joins, and its port
/// -- and each link, the machine at its other end.
fn accesses(config: &Config) -> Vec<String> {
    config
        .wireguard
        .iter()
        .map(|access| {
            format!(
                "{} on port {}",
                access.network.value,
                access.port_or_default()
            )
        })
        .chain(config.links.iter().map(|link| {
            format!(
                "the link {} to {} on port {}",
                link.name, link.peer.name, link.port
            )
        }))
        .collect()
}

/// The sysctl drop-in: proxy ARP on each wire a tunnel is beside, and why.
/// A tunnel's reverse path is the firewall's to filter, loosely, before the
/// connection tracker (`atomos_config::filtering`); the kernel's own filter
/// is off on every interface.
fn settings<'a>(proxied: impl Iterator<Item = &'a str>) -> String {
    let mut out = String::from(
        "# Written by atomos: a wire a tunnel is beside answers for the peers'\n\
         # addresses, which are routed through the tunnel: a host on the wire\n\
         # reaches a peer as it reaches any neighbour. What a tunnel carries is\n\
         # routed asymmetrically; the firewall filters its reverse path loosely.\n",
    );
    for wire in proxied {
        let _ = writeln!(out, "net.ipv4.conf.{wire}.proxy_arp = 1");
    }
    out
}
