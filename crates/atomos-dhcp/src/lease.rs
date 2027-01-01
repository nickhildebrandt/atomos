// SPDX-License-Identifier: Apache-2.0

//! A lease, as the machine takes it from a server's offer or
//! acknowledgement: the option policy (roadmap M21.8), which decides what a
//! network may tell a machine and what it may not.
//!
//! Everything a server says is a claim of whoever is on the link, so every
//! value is bounded before it is believed, and a value outside its bounds is
//! left out and said ([`Lease::left_out`]) rather than taken -- but for what
//! a lease cannot be without: an address the machine may hold, the server's
//! identifier, the lease's time. The rules, each for what it protects:
//!
//! - **The address** is one host's unicast address of the public or private
//!   ranges: not this network (`0.0.0.0/8`), loopback, link-local, multicast,
//!   the reserved block or the broadcast address; its prefix comes from the
//!   mask (option 1), between /8 and /32, or, where a server names none, the
//!   address's classful network, as dhcpcd and systemd-networkd take it.
//! - **Routes**: classless routes (option 121, RFC 3442) where the server
//!   sends them, and then the router (3) is ignored, as RFC 3442 says a client
//!   must; Microsoft's 249 likewise, on the project's own network alone and
//!   only without 121. Option 33, classful and unbounded, is never applied.
//!   Left out: a route whose prefix lies wholly in loopback, multicast, the
//!   reserved block or `0.0.0.0/8`; a default route on the link itself;
//!   a route wider than a /8, a default in disguise (`TunnelVision`'s
//!   `0.0.0.0/1` and `128.0.0.0/1`, CVE-2024-3661), which the plan's ways out
//!   decide and no server; on a network the plan makes no way out, a route
//!   beyond the private ranges (RFC 1918, RFC 6598), as such a network is no
//!   way to the internet; and a second route to a destination. The default
//!   route's router is [`Lease::router`], the rest [`Lease::routes`], which
//!   the Network Manager installs in the link's own table rather than
//!   `main`, so that a full tunnel's rule, asked before `main`, precedes
//!   everything a server says.
//! - **The MTU** (26) is taken between 576 and the card's most -- 1280 at
//!   least where the link carries IPv6, which cannot run below it (RFC 8200,
//!   section 5).
//! - **Names**: the domain (15) and the search domains (119) are names of
//!   letters, digits and hyphens, and a public suffix is refused as one
//!   (`atomos_publicsuffix`).
//! - **NTP's servers** (42) are kept on the project's own network alone, as a
//!   fact shown; atomos keeps time by NTS alone (Q-243).
//! - **The captive portal** (114) is an `https` URI (RFC 8908), or the URN
//!   that says there is none; on a foreign network alone, where one may be.
//! - **The times**: a lease shorter than [`SHORTEST`] is taken as that long
//!   (dhcpcd's floor), so that no server makes a machine renew without
//!   pause; T1 and T2 are the server's where they fall in order before the
//!   lease's end, and half and seven eighths of it otherwise (RFC 2131,
//!   section 4.4.5), each brought forward by up to a twentieth at random --
//!   the "fuzz" the RFC asks so that clients do not renew together. T1 and
//!   T2 are never later than the server said; the lease's end is, where the
//!   server's lease is shorter than the floor.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::LazyLock;
use std::time::Duration;

use atomos_ip_address::{Family, Prefix, Scope};
use atomos_publicsuffix::SuffixList;

use crate::message::Message;
use crate::name::DomainName;
use crate::option::{self, CaptivePortal};
use crate::privacy::Standing;
use crate::{Randomness, search};

/// The shortest lease the machine takes as it is: a shorter one is taken as
/// this long (dhcpcd's `DHCP_MIN_LEASE`).
pub const SHORTEST: Duration = Duration::from_secs(20);

/// The most name servers, NTP servers and routes a lease keeps: more than a
/// network names, a bound on what one message makes the machine keep.
pub const MOST: usize = 16;

/// The least MTU taken (RFC 791's datagram every host takes, and RFC
/// 2132's least for option 26 is 68 -- below what any link carries).
const LEAST_MTU: u16 = 576;

/// The least MTU of a link that carries IPv6 (RFC 8200, section 5).
const LEAST_IPV6_MTU: u16 = 1280;

/// What the card the lease is for can carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Link {
    /// The largest MTU the card takes.
    pub most_mtu: u16,
    /// Whether the link carries IPv6, as it does on a foreign network
    /// (A-6), so that its MTU is 1280 at least.
    pub ipv6: bool,
    /// Whether the plan makes the network a way out: only a way out's lease
    /// routes beyond the private ranges.
    pub way_out: bool,
}

/// A route a lease names but the default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Route {
    /// Its destination's network.
    pub destination: Ipv4Addr,
    /// The length of the destination's prefix, 1 to 32.
    pub length: u8,
    /// The router it goes through; none where the destination is on the
    /// link.
    pub router: Option<Ipv4Addr>,
}

atomos_error::error! {
    /// Why an option a lease carries is not taken, as its [`LeftOut`] says it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Unfit {
        /// Its bytes are none of its type.
        #[error("{}", .0.reason)]
        Malformed(option::Error),
        /// A search list that cannot be read.
        #[error("a search list that cannot be read")]
        Search(#[source] search::Error),
        /// Addresses, none of them a host's unicast one.
        #[error("no unicast address a host may hold")]
        NoUnicast,
        /// An MTU outside what the card carries.
        #[error("{mtu} is outside {floor} to the card's {most}")]
        Mtu {
            /// The MTU said.
            mtu: u16,
            /// The least the link takes.
            floor: u16,
            /// The most the card carries.
            most: u16,
        },
        /// A public suffix as the domain or a search domain.
        #[error("{0} is a public suffix")]
        PublicSuffix(DomainName),
    }
}

/// When a lease is to be renewed, rebound and given up, on the clock the
/// client is driven by (`CLOCK_BOOTTIME`, so that time asleep counts against
/// a lease, RFC 2131 section 4.4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lifetime {
    /// A lease without end (`0xffffffff`, RFC 2131 section 3.3).
    Infinite,
    /// A lease of a time.
    Finite {
        /// When to renew from the server (T1).
        renew: Duration,
        /// When to rebind from any server (T2).
        rebind: Duration,
        /// When the address is given up.
        expire: Duration,
    },
}

/// What the policy left out of a lease, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeftOut {
    /// The option's code.
    pub code: u8,
    /// Why.
    pub why: String,
}

/// A lease as the machine takes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    /// The address.
    pub address: Ipv4Addr,
    /// The length of its network's prefix.
    pub prefix_length: u8,
    /// The server it is from (option 54).
    pub server: Ipv4Addr,
    /// The router of the default route.
    pub router: Option<Ipv4Addr>,
    /// The other routes, in the order the server named them.
    pub routes: Vec<Route>,
    /// The name servers.
    pub name_servers: Vec<Ipv4Addr>,
    /// The domain names are under.
    pub domain: Option<DomainName>,
    /// The domains names are searched under.
    pub search: Vec<DomainName>,
    /// The link's MTU.
    pub mtu: Option<u16>,
    /// NTP's servers, shown and never handed to the clock.
    pub ntp_servers: Vec<Ipv4Addr>,
    /// The captive portal's API, or that there is none.
    pub captive_portal: Option<CaptivePortal>,
    /// Whether the network says it is metered (option 43, as an Android
    /// hotspot says it).
    pub metered: bool,
    /// When it was acknowledged, on the client's clock.
    pub acquired: Duration,
    /// When it is renewed, rebound and given up.
    pub lifetime: Lifetime,
    /// What the policy left out, and why.
    pub left_out: Vec<LeftOut>,
}

atomos_error::error! {
    /// Why a server's message gives no lease.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refusal {
        /// The address is none a host may hold.
        #[error("{0} is no unicast address a host may hold")]
        Address(Ipv4Addr),
        /// The address is its network's own or its broadcast address.
        #[error("{address} is the network's own or its broadcast address on a /{length}")]
        Edge {
            /// The address.
            address: Ipv4Addr,
            /// Its prefix's length.
            length: u8,
        },
        /// No server identifier, or a malformed one.
        #[error("the server's identifier (option 54) is missing or malformed")]
        Server,
        /// A server identifier that is no host's unicast address: renewals and
        /// the release would go there -- to this machine itself where it is
        /// loopback or the unspecified address, on a router to its own server.
        #[error("the server's identifier {0} (option 54) is no host's unicast address")]
        ServerAddress(Ipv4Addr),
        /// No lease time, or a malformed one.
        #[error("the lease's time (option 51) is missing or malformed")]
        Time,
        /// A malformed mask, or one outside /8 to /32.
        #[error("the subnet mask (option 1) is malformed or outside /8 to /32")]
        Mask,
    }
}

impl Lease {
    /// The lease `message` gives on a network of `standing`, through a card
    /// that carries `link`, acknowledged at `now`; `suffixes` the public
    /// suffixes refused as search domains, `random` what brings T1 and T2
    /// forward.
    ///
    /// # Errors
    ///
    /// Where the message gives no lease: see [`Refusal`].
    pub fn of(
        message: &Message,
        (standing, link, suffixes): (&Standing, Link, &SuffixList),
        now: Duration,
        random: &mut dyn Randomness,
    ) -> Result<Self, Refusal> {
        let address = message.your_address;
        if !is_unicast(address) {
            return Err(Refusal::Address(address));
        }
        let Some(Ok(server)) = message.options.server_identifier() else {
            return Err(Refusal::Server);
        };
        if !is_unicast(server) {
            return Err(Refusal::ServerAddress(server));
        }
        let Some(Ok(time)) = message.options.get(option::LEASE_TIME).map(option::seconds) else {
            return Err(Refusal::Time);
        };
        let prefix_length = match message.options.get(option::SUBNET_MASK) {
            None => classful(address),
            Some(mask) => match option::prefix_length(mask) {
                Ok(length) if length >= 8 => length,
                _ => return Err(Refusal::Mask),
            },
        };
        // A prefix guessed from the address's class is no ground to refuse
        // an address on.
        if message.options.contains(option::SUBNET_MASK) && on_an_edge(address, prefix_length) {
            return Err(Refusal::Edge {
                address,
                length: prefix_length,
            });
        }
        let mut lease = Self {
            address,
            prefix_length,
            server,
            router: None,
            routes: Vec::new(),
            name_servers: Vec::new(),
            domain: None,
            search: Vec::new(),
            mtu: None,
            ntp_servers: Vec::new(),
            captive_portal: None,
            metered: false,
            acquired: now,
            lifetime: Lifetime::Infinite,
            left_out: Vec::new(),
        };
        lease.lifetime = lifetime(message, time, now, random, &mut lease.left_out);
        lease.routed(message, standing, link);
        lease.named(message, suffixes);
        lease.mtu = lease.taken(option::INTERFACE_MTU, message, |value| {
            let mtu = option::short(value).map_err(Unfit::Malformed)?;
            let floor = if link.ipv6 { LEAST_IPV6_MTU } else { LEAST_MTU };
            if (floor..=link.most_mtu).contains(&mtu) {
                Ok(mtu)
            } else {
                Err(Unfit::Mtu {
                    mtu,
                    floor,
                    most: link.most_mtu,
                })
            }
        });
        lease.name_servers = lease
            .taken(option::DOMAIN_NAME_SERVER, message, unicast_addresses)
            .unwrap_or_default();
        if standing.is_own() {
            lease.ntp_servers = lease
                .taken(option::NTP_SERVERS, message, unicast_addresses)
                .unwrap_or_default();
            lease.ignored(
                option::CAPTIVE_PORTAL,
                message,
                "the project's own network has no captive portal",
            );
        } else {
            lease.ignored(
                option::NTP_SERVERS,
                message,
                "not taken on a foreign network",
            );
            lease.captive_portal = lease.taken(option::CAPTIVE_PORTAL, message, |value| {
                option::captive_portal(value).map_err(Unfit::Malformed)
            });
        }
        lease.metered = message
            .options
            .get(option::VENDOR_SPECIFIC)
            .is_some_and(option::metered);
        lease.ignored(
            option::WEB_PROXY_AUTO_DISCOVERY,
            message,
            "a proxy a network names is never taken",
        );
        lease.ignored(
            option::STATIC_ROUTE,
            message,
            "classful static routes are never applied",
        );
        Ok(lease)
    }

    /// The router and the routes, as the policy takes them.
    fn routed(&mut self, message: &Message, standing: &Standing, link: Link) {
        let classless = if message.options.contains(option::CLASSLESS_STATIC_ROUTE) {
            Some(option::CLASSLESS_STATIC_ROUTE)
        } else if message
            .options
            .contains(option::MICROSOFT_CLASSLESS_STATIC_ROUTE)
        {
            if standing.is_own() {
                Some(option::MICROSOFT_CLASSLESS_STATIC_ROUTE)
            } else {
                self.ignored(
                    option::MICROSOFT_CLASSLESS_STATIC_ROUTE,
                    message,
                    "not taken on a foreign network",
                );
                None
            }
        } else {
            None
        };
        let given = classless.and_then(|code| {
            self.taken(code, message, |value| {
                option::classless_routes(value).map_err(Unfit::Malformed)
            })
            .map(|routes| (code, routes))
        });
        let Some((code, given)) = given else {
            self.router = self
                .taken(option::ROUTER, message, unicast_addresses)
                .and_then(|routers| routers.into_iter().find(|router| *router != self.address));
            return;
        };
        if message.options.contains(option::ROUTER) {
            self.left_out.push(LeftOut {
                code: option::ROUTER,
                why: "classless routes are given, which a client takes alone (RFC 3442)".to_owned(),
            });
        }
        for route in given {
            let through = (!route.router.is_unspecified()).then_some(route.router);
            let acceptable =
                through.is_none_or(|router| is_unicast(router) && router != self.address);
            if route.length == 0 {
                match through {
                    Some(router) if acceptable && self.router.is_none() => {
                        self.router = Some(router);
                    }
                    // A default route on the link itself, through a router
                    // no host may be, or a second: none is taken, and each
                    // is said.
                    _ => self.left_out.push(LeftOut {
                        code,
                        why: format!(
                            "the default route through {} is none a lease may make",
                            route.router
                        ),
                    }),
                }
                continue;
            }
            let to = format!("the route to {}/{}", route.destination, route.length);
            // The width first: a route no narrower than a /8 is one the
            // blocks below are judged on whole.
            let unfit = if route.length < WIDEST_ROUTE {
                Some(format!(
                    "{to} is wider than a /{WIDEST_ROUTE}, a default in disguise, which the \
                     plan's ways out decide"
                ))
            } else if !acceptable || !leads_anywhere(route.destination) || self.routes.len() >= MOST
            {
                Some(format!(
                    "{to} through {} is none a lease may make",
                    route.router
                ))
            } else if !link.way_out && !is_private(route.destination, route.length) {
                Some(format!(
                    "{to} leaves the private ranges, and the network is no way out"
                ))
            } else if self
                .routes
                .iter()
                .any(|taken| (taken.destination, taken.length) == (route.destination, route.length))
            {
                Some(format!("{to} is a second route there"))
            } else {
                None
            };
            if let Some(why) = unfit {
                self.left_out.push(LeftOut { code, why });
                continue;
            }
            self.routes.push(Route {
                destination: route.destination,
                length: route.length,
                router: through,
            });
        }
    }

    /// The domain and the search domains, public suffixes refused.
    fn named(&mut self, message: &Message, suffixes: &SuffixList) {
        let public = |name: &DomainName| {
            if suffixes.is_public_suffix(&name.to_string()) {
                Err(Unfit::PublicSuffix(name.clone()))
            } else {
                Ok(())
            }
        };
        self.domain = self.taken(option::DOMAIN_NAME, message, |value| {
            let name = option::domain_name(value).map_err(Unfit::Malformed)?;
            public(&name)?;
            Ok(name)
        });
        self.search = self
            .taken(option::DOMAIN_SEARCH, message, |value| {
                let names = search::read(value).map_err(Unfit::Search)?;
                for name in &names {
                    public(name)?;
                }
                Ok(names)
            })
            .unwrap_or_default();
    }

    /// Option `code` of `message` as `reader` takes it: none where the message
    /// does not carry it, or where `reader` refuses it, which is said.
    fn taken<T>(
        &mut self,
        code: u8,
        message: &Message,
        reader: impl FnOnce(&[u8]) -> Result<T, Unfit>,
    ) -> Option<T> {
        let value = message.options.get(code)?;
        match reader(value) {
            Ok(taken) => Some(taken),
            Err(unfit) => {
                self.left_out.push(LeftOut {
                    code,
                    why: atomos_error::said(&unfit),
                });
                None
            }
        }
    }

    /// Option `code`, never taken, said where `message` carries it.
    fn ignored(&mut self, code: u8, message: &Message, why: &str) {
        if message.options.contains(code) {
            self.left_out.push(LeftOut {
                code,
                why: why.to_owned(),
            });
        }
    }
}

/// When a lease of `time` seconds acknowledged at `now` is renewed, rebound
/// and given up: see the module's rules.
fn lifetime(
    message: &Message,
    time: u32,
    now: Duration,
    random: &mut dyn Randomness,
    left_out: &mut Vec<LeftOut>,
) -> Lifetime {
    if time == u32::MAX {
        return Lifetime::Infinite;
    }
    let lease = Duration::from_secs(u64::from(time)).max(SHORTEST);
    let said = (
        said_time(message, option::RENEWAL_TIME, left_out),
        said_time(message, option::REBINDING_TIME, left_out),
    );
    let (renew, rebind) = renewal_times(said, lease, left_out);
    // One share for both, so that T1 stays before T2.
    let mut bytes = [0u8; 2];
    random.fill(&mut bytes);
    let share = u32::from(u16::from_be_bytes(bytes));
    Lifetime::Finite {
        renew: now + brought_forward(renew, share),
        rebind: now + brought_forward(rebind, share),
        expire: now + lease,
    }
}

/// The time option `code` of `message` says, where it says one; a
/// malformed one left out, and said.
fn said_time(message: &Message, code: u8, left_out: &mut Vec<LeftOut>) -> Option<Duration> {
    match option::seconds(message.options.get(code)?) {
        Ok(seconds) => Some(Duration::from_secs(u64::from(seconds))),
        Err(error) => {
            left_out.push(LeftOut {
                code,
                why: atomos_error::said(&Unfit::Malformed(error)),
            });
            None
        }
    }
}

/// T1 and T2 of a lease of `lease`, each as the server said it where it
/// keeps 0 < T1 < T2 < the lease's end with the other -- as said, or the
/// RFC's default (RFC 2131, section 4.4.5: half the lease, seven eighths of
/// it) --, its default where not, and each left out said under its own
/// code.
fn renewal_times(
    (renew, rebind): (Option<Duration>, Option<Duration>),
    lease: Duration,
    left_out: &mut Vec<LeftOut>,
) -> (Duration, Duration) {
    let mut record = |code: u8, why: &str| {
        left_out.push(LeftOut {
            code,
            why: why.to_owned(),
        });
    };
    let within = |time: &Duration| !time.is_zero() && *time < lease;
    let renew_within = renew.filter(within);
    let rebind_within = rebind.filter(within);
    if renew.is_some() && renew_within.is_none() {
        record(option::RENEWAL_TIME, "T1 is not within the lease");
    }
    if rebind.is_some() && rebind_within.is_none() {
        record(option::REBINDING_TIME, "T2 is not within the lease");
    }
    let (half, seven_eighths) = (lease / 2, lease * 7 / 8);
    match (renew_within, rebind_within) {
        (Some(renew), Some(rebind)) if renew < rebind => (renew, rebind),
        (Some(_), Some(_)) => {
            record(option::RENEWAL_TIME, "T1 is not before T2");
            record(option::REBINDING_TIME, "T2 is not after T1");
            (half, seven_eighths)
        }
        (Some(renew), None) if renew < seven_eighths => (renew, seven_eighths),
        (Some(_), None) => {
            record(option::RENEWAL_TIME, "T1 is not before T2's default");
            (half, seven_eighths)
        }
        (None, Some(rebind)) if half < rebind => (half, rebind),
        (None, Some(_)) => {
            record(option::REBINDING_TIME, "T2 is not after T1's default");
            (half, seven_eighths)
        }
        (None, None) => (half, seven_eighths),
    }
}

/// `time` brought forward by `share` 65,535ths of a twentieth of it.
fn brought_forward(time: Duration, share: u32) -> Duration {
    time.saturating_sub(time / 20 * share / u32::from(u16::MAX))
}

/// The addresses of `value` that are one host's unicast ones, the first
/// [`MOST`].
fn unicast_addresses(value: &[u8]) -> Result<Vec<Ipv4Addr>, Unfit> {
    let addresses = option::addresses(value).map_err(Unfit::Malformed)?;
    let kept: Vec<Ipv4Addr> = addresses
        .into_iter()
        .filter(|address| is_unicast(*address))
        .take(MOST)
        .collect();
    if kept.is_empty() {
        return Err(Unfit::NoUnicast);
    }
    Ok(kept)
}

/// Whether `address` is one host's unicast address of the public or private
/// ranges: one a host may be numbered with ([`atomos_ip_address::assignable`])
/// that is not link-local, which a server never hands out.
#[must_use]
pub fn is_unicast(address: Ipv4Addr) -> bool {
    leads_anywhere(address) && atomos_ip_address::scope(address.into()) != Scope::LinkLocal
}

/// Whether a route to `destination` -- a /8 or narrower, as no wider one is
/// taken -- leads anywhere a route may: not into "this network", the
/// loopback, multicast, the reserved block or the broadcast address, which
/// no host is numbered with ([`atomos_ip_address::assignable`]).
fn leads_anywhere(destination: Ipv4Addr) -> bool {
    atomos_ip_address::assignable(destination.into())
}

/// Whether `address` is the network's own or its broadcast address on the
/// network of `prefix_length` bits around it, which no host holds; a /31
/// has neither (RFC 3021), a /32 is the one address alone.
fn on_an_edge(address: Ipv4Addr, prefix_length: u8) -> bool {
    prefix_length <= 30
        && Prefix::new(address.into(), prefix_length).is_ok_and(|network| {
            [network.network().address(), network.last()].contains(&IpAddr::V4(address))
        })
}

/// The widest route a lease makes: a wider one is a default in disguise.
const WIDEST_ROUTE: u8 = 8;

/// Whether `destination`/`length` lies wholly in a private network (RFC
/// 1918) or the shared one (RFC 6598): inside one block of those scopes.
fn is_private(destination: Ipv4Addr, length: u8) -> bool {
    Prefix::new(destination.into(), length)
        .is_ok_and(|route| PRIVATE.iter().any(|block| block.covers(route)))
}

/// The private networks (RFC 1918) and the shared one (RFC 6598), the
/// blocks of the one scope table of those scopes (decision 0364), drawn
/// once.
static PRIVATE: LazyLock<Vec<Prefix>> = LazyLock::new(|| {
    atomos_ip_address::blocks(Family::Ipv4, |scope, _| {
        matches!(scope, Scope::Private | Scope::Shared)
    })
});

/// The length of the classful network `address` is in (RFC 791): /8 for
/// class A, /16 for B, /24 for C.
fn classful(address: Ipv4Addr) -> u8 {
    match address.octets()[0] {
        0..=127 => 8,
        128..=191 => 16,
        _ => 24,
    }
}
