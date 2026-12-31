// SPDX-License-Identifier: Apache-2.0

//! The network plan: what a machine's networks are, as the build (or the
//! installer, for a machine whose wiring it finds) derives them from the
//! configuration and the machine's bindings, and as the atomos Network
//! Manager's reconciler reads it at its start (research
//! atomos-network-manager, section 4.6, layer P).
//!
//! The plan is the one Rust definition of the network's entities: the
//! networks, the links that carry them, the addresses, routes and routing
//! rules, the ways out, the sessions a provider is dialled with, the
//! wireless networks, the `WireGuard` peers and the VRRP groups, when a
//! session is renewed and what defers it -- and the
//! enforcement element, the run-time entity the firewall's sets hold. The
//! plan's writer (`atomos_settings::plan`), the reconciler, its agents and
//! the fuzz target `read_plan` all take them from here, so that what the
//! build derives and what the daemon reads are one description (CONTRIBUTING
//! §5).
//!
//! Three properties hold for every value:
//!
//! - **Every address, route and rule carries its address family**, in its
//!   [`atomos_ip_address::Prefix`] or [`std::net::IpAddr`]: IPv6 is an addition to a plan,
//!   never a redesign of it.
//! - **A secret is named, never held**: a [`SecretReference`] is the vault
//!   entry the secret is in, and [`Plan::secret`] the one answer of which
//!   network's secret is which, which the keyring answers the Network
//!   Manager's request for one by (REQ-VAULT-138).
//! - **A plan [`read`] is a plan that holds together**: every name it
//!   references is declared, nothing is declared twice, the links' lower
//!   links form no cycle, and every number is within its protocol's
//!   bounds. The reconciler acts on nothing a reader of the file could not
//!   have refused, and makes the links in the order [`Plan::ordered`]
//!   gives them -- each after its parent and its master, on the same graph
//!   the reader's cycles are found on. It takes only an [`OrderedPlan`],
//!   which nothing else makes.
//!
//! A link the hardware brings is wired to a socket, which the configuration
//! and the settings name by its hardware address or its PCI slot; both are
//! held to the one form here ([`is_socket`]).

#![forbid(unsafe_code)]

/// Where an image holds its machine's plan: written by the build, read by
/// the Network Manager at its start -- one path for both -- and by the
/// keyring, which answers the Network Manager's request for a network's
/// secret by it ([`Plan::secret`]).
pub const PLACE: &str = "/etc/atomos/network-plan.json";

mod authentication;
mod bridge;
mod cards;
mod entities;
mod file;
mod learnt;
mod names;
mod renewal;
mod sockets;
mod stack;
mod tunnels;

pub use authentication::{Authentication, PAP_ACKNOWLEDGEMENT, Refused};
pub use bridge::{Port, PortFlag, Vlans};
pub use cards::{Card, DevicePath, HardwareAddress, Unidentified};
pub use entities::{
    Address, Addressing, BondMode, CongestionControl, EnforcementElement, Link, LinkKind,
    MacvlanMode, Network, Peer, Place, Plan, Route, Rule, Secret, Session, Vrrp, VrrpGroup,
    WATCH_FAILURES, WATCH_INTERVAL, WAY_OUT_CONGESTION, WayOut, Wlan, held_metric,
};
pub use file::{Error, read};
pub use learnt::{
    AsideRule, LEARNT_AT_MOST, LEARNT_TABLES, Learning, LearntRouting, MAIN, RULE_ASIDE,
    RULE_ASIDE_OF_PLACES, RULE_LEARNT, learnt_routing,
};
pub use names::{
    Country, InterfaceName, SecretReference, Uncountried, Unnamed, Unreferenced, Untagged, VlanId,
    WORLD, beside_the_wire, derived, pppoe_port, pppoe_vlan,
};
pub use renewal::{DAY, LEARNT, NEVER, Renewal, Span, Unrenewable, Veto, Work, minute_of_day};
pub use sockets::{A_SOCKET, is_hardware_address, is_pci_path, is_socket};
pub use stack::OrderedPlan;
pub use tunnels::{RULE_TUNNELS, TUNNEL_TABLES, TUNNELS_AT_MOST, tunnel_place, tunnel_routing};
