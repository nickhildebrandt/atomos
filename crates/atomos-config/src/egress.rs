// SPDX-License-Identifier: Apache-2.0

//! What the clients of the networks a router serves send out, beyond what a
//! route permits: decided here from the configuration and from nothing
//! else, so that the firewall's rules, the proof of them and the claims a
//! running machine is held to read one decision.
//!
//! - **The DNS bypass closed** (roadmap M5.61, REQ-FIREWALL-176, -177): on
//!   every network whose names this machine serves ([`Served::Dns`]), a
//!   question a client sends to port 53 of any address but the machine's is
//!   answered by the machine's own resolver -- the firewall redirects it,
//!   counting each client in a set of its own ([`redirected_set`]) -- and
//!   DNS over TLS or over QUIC, port 853, crosses to nobody: the machine
//!   alone answers there. A client that names another resolver is answered
//!   by the one the network's filtering is in (M5.53), and a client that
//!   would encrypt its questions to a resolver of its own choice falls back
//!   to the network's. Where the network's names are left out
//!   (`networks.without: [dns, ntp]`), the closure is left out with them:
//!   its clients ask a resolver of the project's that this machine is not.
//! - **The egress default** (M5.124, REQ-FIREWALL-73, -74; Q-561): a
//!   network that reaches the internet through a route of every port
//!   reaches it on every port but the short denylist the owner named -- the
//!   registered ports of the catalogue's families [`DENIED_OUTWARD`], mail
//!   between servers and the legacy protocols of a LAN. A route that names
//!   its ports carries those, a port of the denylist among them the
//!   exception (Q-561: "an exception is a route in the project"). Each drop
//!   is counted for its network and said in the kernel's log, ten a second
//!   at most ([`Denied`]).
//! - **An egress attempt from a network without an internet route** --
//!   one the machine serves, whose clients no route takes to a way out --
//!   is dropped, as before, and now counted for its network and said
//!   ([`Unrouted`]).
//!
//! A drop of the denylist and an egress attempt without a route are
//! **containment signals** (Q-561, decision 0161, REQ-OBSERVE-240): each
//! is a line of the kernel's log that begins with its network's prefix
//! ([`Signal::said`]) and a named counter of its network
//! ([`Signal::counter`]), which the containment engine (roadmap M5.127)
//! reads.
//!
//! This is IPv4's: no IPv6 crosses a machine atomos builds (Q-570, F06).

use crate::protocols::{DENIED_OUTWARD, registered};
use crate::schema::Config;
use crate::schema::firewall::{Port, Protocol};
use crate::schema::networks::{Network, Role, Served};

/// The port a client asks a resolver on in the clear, over UDP and TCP:
/// atomos-dns's one ([`atomos_dns::PORT`], RFC 1035 section 4.2).
pub const DNS: u16 = atomos_dns::PORT;

/// The port DNS over TLS (RFC 7858) and DNS over QUIC (RFC 9250 section
/// 4.1.1) are asked on, over TCP and UDP: atomos-dns's one
/// ([`atomos_dns::TLS_PORT`]).
pub const ENCRYPTED_DNS: u16 = atomos_dns::TLS_PORT;

/// The networks whose DNS bypass is closed: those this machine serves
/// names on, in the order the configuration writes them.
#[must_use]
pub fn closed_dns(config: &Config) -> Vec<&Network> {
    config
        .networks
        .iter()
        .filter(|network| network.serves(Served::Dns))
        .collect()
}

/// The name Firefox asks before it sends its questions over HTTPS to a
/// resolver of its own, and does not where it is absent: the network's
/// resolver says so (Mozilla's canary domain).
pub const CANARY: &str = "use-application-dns.net";

/// The first labels of the names a client looks up to find, on a network
/// that names none, a service that takes its traffic elsewhere: a proxy
/// (WPAD) and a router of IPv6 over IPv4 (ISATAP, RFC 5214).
pub const DISCOVERED: [&str; 2] = ["wpad", "isatap"];

/// The type of the zone a network's view holds of each name it answers
/// absent ([`answered_absent`]): Unbound's word, which the resolver's unit
/// writes the view with and a breaker that told the view sets again.
pub const ABSENT_ZONE: &str = "always_nxdomain";

/// The names the resolver answers absent, with every name beneath them, to
/// the clients of a network whose DNS bypass is closed and that declares no
/// proxy (REQ-NET-609, Q-568), whose clients search `domains`: the canary
/// ([`CANARY`]), and each of [`DISCOVERED`] alone and under each domain a
/// client devolves its search to -- each of `domains` and every name above
/// it of two labels or more, as Windows devolves -- each once, in order.
#[must_use]
pub fn answered_absent(domains: &[&str]) -> Vec<String> {
    let mut searched: Vec<&str> = Vec::new();
    for domain in domains {
        let mut above = *domain;
        while above.contains('.') {
            if !searched.contains(&above) {
                searched.push(above);
            }
            above = above.split_once('.').map_or("", |(_, rest)| rest);
        }
    }
    let mut out = vec![CANARY.to_owned()];
    for label in DISCOVERED {
        out.push(label.to_owned());
        out.extend(searched.iter().map(|domain| format!("{label}.{domain}")));
    }
    out
}

/// The set each client of `network` is counted in whose question the
/// firewall redirected to the machine's resolver: an element a client,
/// its counter what was redirected of its.
#[must_use]
pub fn redirected_set(network: &str) -> String {
    format!("dns.redirected.{network}")
}

/// What a route from one network to a way out withholds of what it would
/// carry: the denylist's ports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denied<'c> {
    /// The network the route is from.
    pub from: &'c str,
    /// The way out it leads to.
    pub to: &'c str,
    /// The ports withheld, in order.
    pub ports: Vec<Port>,
    /// Where the route is written: at its `from`.
    pub written: crate::error::Location,
}

impl Denied<'_> {
    /// The ports withheld over `protocol`, in order.
    #[must_use]
    pub fn over(&self, protocol: Protocol) -> Vec<u16> {
        self.ports
            .iter()
            .filter(|port| port.protocol == protocol)
            .map(|port| port.number)
            .collect()
    }
}

/// Every route from a network to a way out that carries every port, in the
/// order of the routes, with the denylist's ports: what the egress default
/// withholds there. A route that names its ports carries those alone -- a
/// port of the denylist among them is the exception, a route of the
/// project (Q-561) -- and withholds nothing more. A pair of networks has
/// one route at most, which the configuration holds to.
#[must_use]
pub fn denied(config: &Config) -> Vec<Denied<'_>> {
    let ways_out: Vec<&str> = config
        .ways_out()
        .into_iter()
        .map(|network| network.name.value.as_str())
        .collect();
    config
        .firewall
        .routes
        .iter()
        .filter(|route| {
            ways_out.contains(&route.to.value.as_str()) && crate::openings::carried(route).is_none()
        })
        .map(|route| Denied {
            from: route.from.value.as_str(),
            to: route.to.value.as_str(),
            ports: registered(&DENIED_OUTWARD),
            written: crate::schema::at(&route.from),
        })
        .collect()
}

/// A network this machine serves whose clients no route takes to a way
/// out, on a machine that has one: what they send out is an egress attempt
/// from a network without an internet route.
#[derive(Debug, Clone)]
pub struct Unrouted<'c> {
    /// The network.
    pub network: &'c Network,
    /// The machine's ways out, which it is held from.
    pub ways_out: Vec<&'c Network>,
}

/// Every network this machine serves whose clients no route takes to a way
/// out, in the order the configuration writes them: none on a machine with
/// no way out.
#[must_use]
pub fn unrouted(config: &Config) -> Vec<Unrouted<'_>> {
    let ways_out = config.ways_out();
    if ways_out.is_empty() {
        return Vec::new();
    }
    config
        .networks
        .iter()
        .filter(|network| network.role.value == Role::Provider)
        .filter(|network| {
            !config.firewall.routes.iter().any(|route| {
                route.from.value == network.name.value
                    && ways_out.iter().any(|way| way.name.value == route.to.value)
            })
        })
        .map(|network| Unrouted {
            network,
            ways_out: ways_out.clone(),
        })
        .collect()
}

/// A containment signal of one network's (decision 0161, REQ-OBSERVE-240):
/// what its clients sent out that the firewall withheld.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    /// A port of the denylist, to a way out ([`Denied`]).
    Denied,
    /// Anything, to a way out no route takes the network to
    /// ([`Unrouted`]).
    Unrouted,
}

impl Signal {
    /// Both, in order.
    pub const BOTH: [Self; 2] = [Self::Denied, Self::Unrouted];

    /// The word that names it in its counter and its log.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Denied => "denied",
            Self::Unrouted => "unrouted",
        }
    }

    /// The counter of `network`'s: `egress.denied.private`.
    #[must_use]
    pub fn counter(self, network: &str) -> String {
        format!("egress.{}.{network}", self.word())
    }

    /// What the kernel's log says of each, ten a second at most, before
    /// the packet: `atomos-egress-denied private: `.
    #[must_use]
    pub fn said(self, network: &str) -> String {
        format!("atomos-egress-{} {network}: ", self.word())
    }
}
