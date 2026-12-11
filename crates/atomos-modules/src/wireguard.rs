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
//! - **Loose reverse-path filtering on each tunnel's interface** (master prompt
//!   §27): every other interface keeps the hardening's strict mode, and what a
//!   tunnel carries beside an ordinary network is routed asymmetrically by its
//!   nature.
//! - **Proxy ARP on each wire a tunnel is beside**: a host on the wire asks
//!   for a peer's address as for any neighbour's, and the wire's interface
//!   answers for it -- the peer's route leads through the tunnel, so the
//!   kernel answers for that address and no other on the network.
//!
//! A link between sites (Q-274) is one more tunnel: its own interface, named
//! by the link, filtered as loosely, its peer the other end.
//!
//! Written for each interface by name, so that systemd applies the lines as
//! the interface appears.

use std::fmt::Write as _;

use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "wireguard";

/// What shows the kernel's `WireGuard` state.
const TOOLS: &str = "wireguard-tools";

/// What asks a link's other end whether the link carries (Q-274), on an end
/// of one.
const PING: &str = "iputils-ping";

/// Where the loose filtering is written: beside the hardening's own, read
/// after it is applied to every interface that exists and again for each one
/// that appears.
const SYSCTL: &str = "/etc/sysctl.d/70-atomos-wireguard.conf";

/// The module.
#[derive(Debug)]
pub struct WireGuard;

impl Module for WireGuard {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    fn after(&self) -> &'static [&'static str] {
        &[systemfile::ID, apt::ID]
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        // Declared by the first access, or else by the first link between
        // sites (Q-274), whose tunnel is one more.
        let declared = match (config.wireguard.first(), config.links.first()) {
            (Some(first), _) => ("wireguard", at(&first.network)),
            (None, Some(link)) => ("links", link.entered),
            (None, None) => return Ok(Vec::new()),
        };
        let tunnels: Vec<String> = config
            .wireguard
            .iter()
            .map(|access| config.tunnel_of(access))
            .chain(config.links.iter().map(|link| link.name.clone()))
            .collect();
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
            .with("packages", packages.join(" "))
            .declared(declared.0, declared.1)
            .writes(Place::path(SYSCTL))
            .with("tunnels", tunnels.join(" "))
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
        let tunnels = step
            .inputs
            .get("tunnels")
            .ok_or_else(|| missing("tunnels"))?;
        let proxied = step
            .inputs
            .get("proxied")
            .ok_or_else(|| missing("wires to answer on"))?;
        let packages = step
            .inputs
            .get("packages")
            .ok_or_else(|| missing("packages"))?;
        apt::install(
            build,
            &Request {
                packages: packages.split_whitespace().map(str::to_owned).collect(),
            },
        )?;
        systemfile::install(
            build.image,
            &SystemFile {
                path: SYSCTL.to_owned(),
                contents: settings(tunnels.split_whitespace(), proxied.split_whitespace()),
                because: "what a tunnel carries is routed asymmetrically (master prompt §27), \
                          and a tunnel beside a wire is answered for on it"
                    .to_owned(),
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

/// The sysctl drop-in: loose reverse-path filtering on each tunnel's
/// interface, proxy ARP on each wire one is beside, and the reasons beside
/// them.
fn settings<'a>(
    tunnels: impl Iterator<Item = &'a str>,
    proxied: impl Iterator<Item = &'a str>,
) -> String {
    let mut out = String::from(
        "# Written by atomos: what a WireGuard tunnel carries beside an ordinary\n\
         # network is routed asymmetrically, so its interface filters by reverse\n\
         # path loosely (2); every other interface keeps the strict mode.\n",
    );
    for tunnel in tunnels {
        let _ = writeln!(out, "net.ipv4.conf.{tunnel}.rp_filter = 2");
    }
    let mut proxied = proxied.peekable();
    if proxied.peek().is_some() {
        out.push_str(
            "# A wire a tunnel is beside answers for the peers' addresses, which are\n\
             # routed through the tunnel: a host on the wire reaches a peer as it\n\
             # reaches any neighbour.\n",
        );
    }
    for wire in proxied {
        let _ = writeln!(out, "net.ipv4.conf.{wire}.proxy_arp = 1");
    }
    out
}
