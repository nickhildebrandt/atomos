// SPDX-License-Identifier: Apache-2.0

//! What the crate's integration tests share, by topic: the reflector's
//! table and the networks it names, the DNS records the multicast DNS
//! tests announce, and the units of time the tests count the reflector's
//! windows and budgets in.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::time::Duration;

use atomos_dns::message::{CLASS_IN, Data, Record};
use atomos_interface_name::InterfaceName;
use atomos_reflect::table::{Network, Pair, Port, Ports, Reach, Table};

// The table -------------------------------------------------------------

/// The search port the build gives the SSDP reflector: the one the
/// firewall opens on every announcing network (atomos-config's
/// `REFLECTOR_SEARCH_PORT`, which this crate does not link).
pub(crate) const SEARCH_PORT: u16 = 61_900;

/// A network of clients that may reach a printer on [`IOT`] and a server
/// on itself, [`NAS`].
pub(crate) const LAN: &str = "lan";
/// A network of devices: [`PRINTER`] and [`CAMERA`].
pub(crate) const IOT: &str = "iot";
/// A network of guests, which may reach [`CAMERA`]'s one port alone.
pub(crate) const GUEST: &str = "guest";

/// The router's own address on [`LAN`].
pub(crate) const LAN_ROUTER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);
/// The router's own address on [`IOT`].
pub(crate) const IOT_ROUTER: Ipv4Addr = Ipv4Addr::new(192, 168, 2, 1);
/// The router's own address on [`GUEST`].
pub(crate) const GUEST_ROUTER: Ipv4Addr = Ipv4Addr::new(192, 168, 3, 1);
/// The address on [`IOT`] of the router's partner, where a test makes the
/// machine a member of a router pair.
pub(crate) const IOT_PARTNER: Ipv4Addr = Ipv4Addr::new(192, 168, 2, 2);

/// A server on [`LAN`], which its own network's clients may reach.
pub(crate) const NAS: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 10);
/// A client on [`LAN`].
pub(crate) const LAPTOP: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 50);
/// A printer on [`IOT`], which [`LAN`] reaches on its listed ports.
pub(crate) const PRINTER: Ipv4Addr = Ipv4Addr::new(192, 168, 2, 20);
/// A camera on [`IOT`], which [`GUEST`] reaches on `tcp/8080` alone.
pub(crate) const CAMERA: Ipv4Addr = Ipv4Addr::new(192, 168, 2, 30);
/// A client on [`GUEST`].
pub(crate) const PHONE: Ipv4Addr = Ipv4Addr::new(192, 168, 3, 40);
/// An address on none of the table's networks.
pub(crate) const BEYOND: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 5);

/// `written` as a port, which it is.
pub(crate) fn port(written: &str) -> Port {
    written
        .parse()
        .expect("a port as the configuration writes one")
}

/// The ports `written` lists.
pub(crate) fn listed(written: &[&str]) -> Ports {
    Ports::Listed(written.iter().map(|one| port(one)).collect::<BTreeSet<_>>())
}

/// A network called `name`, the machine at `address` on it, `prefix` bits
/// long.
pub(crate) fn network(name: &str, address: Ipv4Addr, prefix: u8) -> Network {
    Network {
        name: InterfaceName::read(name.as_bytes())
            .unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused))),
        address,
        prefix,
        routers: Vec::new(),
    }
}

/// A route's allowance from `listener` to the whole of `announcer`, on
/// `ports`.
pub(crate) fn route(announcer: &str, listener: &str, ports: Ports) -> Pair {
    Pair {
        announcer: announcer.to_owned(),
        listener: listener.to_owned(),
        reach: vec![Reach { host: None, ports }],
    }
}

/// A server's allowance from `listener` to `host` on `announcer`, on
/// `ports`.
pub(crate) fn served(announcer: &str, listener: &str, host: Ipv4Addr, ports: Ports) -> Pair {
    Pair {
        announcer: announcer.to_owned(),
        listener: listener.to_owned(),
        reach: vec![Reach {
            host: Some(host),
            ports,
        }],
    }
}

/// The three networks, each a /24, and no pair.
pub(crate) fn unpaired() -> Table {
    Table {
        search_port: SEARCH_PORT,
        networks: vec![
            network(LAN, LAN_ROUTER, 24),
            network(IOT, IOT_ROUTER, 24),
            network(GUEST, GUEST_ROUTER, 24),
        ],
        pairs: Vec::new(),
    }
}

/// The table most tests reflect along, its pairs in this order:
/// 0. [`IOT`] to [`LAN`], a route: any of IOT's addresses on `tcp/80` and
///    `tcp/631`;
/// 1. [`LAN`] to itself, a server: [`NAS`] on every port;
/// 2. [`IOT`] to [`GUEST`], a server: [`CAMERA`] on `tcp/8080`.
///
/// Nothing is paired from [`LAN`] or [`GUEST`] to [`IOT`]: what is
/// announced there, and what is asked on IOT, goes nowhere.
pub(crate) fn routed() -> Table {
    Table {
        pairs: vec![
            route(IOT, LAN, listed(&["tcp/80", "tcp/631"])),
            served(LAN, LAN, NAS, Ports::Every),
            served(IOT, GUEST, CAMERA, listed(&["tcp/8080"])),
        ],
        ..unpaired()
    }
}

// DNS records -----------------------------------------------------------

/// A record of `owner`, of the internet class and no cache-flush bit,
/// holding `data` for `ttl` seconds.
pub(crate) fn record(owner: &str, ttl: u32, data: Data) -> Record {
    Record {
        name: owner.parse().expect("a name"),
        class: CLASS_IN,
        ttl,
        data,
    }
}

// Time ------------------------------------------------------------------

/// The finest step the budgets are counted in.
pub(crate) const MICROSECOND: Duration = Duration::from_micros(1);
/// The step a window is held to on either side of its end.
pub(crate) const MILLISECOND: Duration = Duration::from_millis(1);
/// The unit SSDP's `MX` and `max-age` are written in.
pub(crate) const SECOND: Duration = Duration::from_secs(1);
