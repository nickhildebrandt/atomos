// SPDX-License-Identifier: Apache-2.0

//! The Network Monitor portal, `org.freedesktop.portal.NetworkMonitor`
//! version 3: whether the machine has a way to the networks beyond it, as
//! the kernel's links and routes say -- the one reading of them
//! (`atomos_netlink::route`, decision 0312) that the atomos Network Manager
//! takes its input from --, and whether it reaches a host.
//!
//! **Why it is served.** A development environment's programs are told
//! `GIO_USE_PORTALS=1` (decision 0298), and GLib then takes this portal for
//! its `GNetworkMonitor` wherever the portal's name has an owner. Measured
//! on Debian 13's GLib 2.84.4 (the block envportals, 2026-12-30): with a
//! portal that does not serve this interface, GLib asks `GetStatus`, is
//! refused, warns, and holds the network unavailable and the connectivity
//! "local" for as long as the program runs -- a program that waits for the
//! network waits forever -- and `g_network_monitor_can_reach` fails.
//!
//! **What it says** (the portal specification's words):
//!
//! - *available*: the machine has a way out -- a unicast default route of
//!   either family in a table of its own (not the kernel's local table),
//!   leaving by a link that is up with its carrier, or by no one link the
//!   route names. A link going down, or losing its carrier, takes it away.
//! - *connectivity*: 4, "full network", where it has a way out, and 1,
//!   "local only", where it has none. 2, "limited", and 3, "captive
//!   portal", need the network's check of its connectivity (roadmap
//!   M21.14), which no image runs yet: no answer of this portal is 2 or 3
//!   before it.
//! - *metered*: false. Whether a network is metered is the network's own
//!   word (DHCP's option 43) and the plan's, M21.14 again.
//!
//! **When it says it changed.** The kernel announces every link and route
//! that changes ([`LINK_ANNOUNCEMENTS`], [`ROUTE_ANNOUNCEMENTS`]); the
//! portal takes every datagram of them that came -- or a queue that ran
//! over, which may have held one --, reads the links and routes again
//! once for them all, and says `changed` where the status it would answer
//! differs from the one it said.
//!
//! **Whether a host is reached** (`CanReach`): an address is asked of the
//! kernel itself, the route it would send a packet there by
//! ([`lookup_message`], what `ip route get` asks), its rules and tables
//! included; reached where that route delivers, by a link that is up with
//! its carrier -- the kernel keeps an IPv4 route over a link that lost its
//! carrier, marked `linkdown`, and reaches nothing by it. A name is not looked up:
//! a lookup holds the portal's one thread for as long as the resolver
//! takes, every other caller's answer with it, so a name is believed
//! reached where the machine has a way out -- `localhost` and the names
//! below it (RFC 6761, section 6.3) always, as they name the machine.

use std::net::IpAddr;
use std::os::fd::{AsFd, OwnedFd};
use std::time::{Duration, Instant};

use atomos_dbus::value::{Array, Value};
use atomos_event_loop::{Interest, Readiness};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_netlink::route::{
    LINK_ANNOUNCEMENTS, LinkMessage, Lookup, Observed, ROUTE_ANNOUNCEMENTS, RouteMessage,
    RouteNetlinkMessage, UNICAST, link_in, lookup_message, observed, route,
};
use atomos_netlink::{Answer, Heard, Requests, flags};
use atomos_syscall::net::netlink::{ROUTE, SocketAddrNetlink, socket};
use atomos_syscall::net::{RecvFlags, Waiting, bind, recv, sendto};
use atomos_syscall_process::Errno;

/// The interface.
pub const INTERFACE: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.portal.NetworkMonitor",
);

/// The version served: 3, `GetStatus` and `CanReach` beside the three
/// methods of version 2.
pub const VERSION: u32 = 3;

/// The kernel's own table of the machine's local and broadcast addresses
/// (`RT_TABLE_LOCAL`): its routes lead nowhere beyond the machine.
const LOCAL_TABLE: u32 = 255;

/// The longest datagram read whole: the kernel fills a dump's datagrams up
/// to a page, or to the size of the reader's buffer up to 32 KiB.
const DATAGRAM: usize = 32 * 1024;

/// How long the kernel is given to answer: it answers at once, from its
/// own tables.
const PATIENCE: Duration = Duration::from_secs(5);

/// The types of a route that delivers a packet (rtnetlink(7)'s `RTN_*`):
/// unicast, local, broadcast, anycast and multicast. A blackhole, an
/// unreachable, a prohibited and a thrown one do not.
const DELIVERING: [u8; 5] = [UNICAST, 2, 3, 4, 5];

/// What the machine's network is, as the specification's values say it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    /// Whether the machine has a way out.
    pub available: bool,
    /// Whether the network is metered.
    pub metered: bool,
    /// How far it reaches.
    pub connectivity: Connectivity,
}

/// The connectivity's values (the specification's `GetConnectivity`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Connectivity {
    /// 1: the machine has no route to the internet.
    Local = 1,
    /// 2: a route, and the internet not reached through it.
    Limited = 2,
    /// 3: a captive portal stands in the way.
    Captive = 3,
    /// 4: the internet is reached.
    Full = 4,
}

impl Connectivity {
    /// Its number on the bus.
    #[must_use]
    pub const fn number(self) -> u32 {
        self as u32
    }
}

impl Status {
    /// The status the kernel's links and routes `observed` say.
    #[must_use]
    pub fn of(observed: &Observed) -> Self {
        let running = |index: u32| {
            observed
                .indexed(index)
                .is_some_and(|link| link.up && link.carrier)
        };
        let available = observed.routes.iter().any(|route| {
            route.destination.length() == 0
                && route.kind == UNICAST
                && route.table != LOCAL_TABLE
                && route.link.is_none_or(running)
        });
        Self {
            available,
            metered: false,
            connectivity: if available {
                Connectivity::Full
            } else {
                Connectivity::Local
            },
        }
    }

    /// The status as `GetStatus` answers it: `a{sv}` of `available`,
    /// `metered` and `connectivity`.
    #[must_use]
    pub fn wire(&self) -> Value {
        Value::Array(Array::variant_dictionary([
            ("available".to_owned(), Value::Boolean(self.available)),
            ("metered".to_owned(), Value::Boolean(self.metered)),
            (
                "connectivity".to_owned(),
                Value::Uint32(self.connectivity.number()),
            ),
        ]))
    }
}

/// Why the kernel's network could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The kernel refused a call.
    #[error("the kernel refused {call}")]
    Kernel {
        /// What was asked.
        call: &'static str,
        /// Its answer.
        #[source]
        source: Errno,
    },
    /// The kernel's answer did not read, or refused what was asked.
    #[error("the kernel's answer did not read")]
    Answer(#[from] atomos_netlink::Error),
    /// A request could not be framed: an attribute longer than its length
    /// can say, which no lookup's few addresses are.
    #[error("a request to the kernel could not be framed")]
    Framed(#[from] atomos_netlink::attributes::Overlong),
    /// The kernel changed its tables during every dump.
    #[error("the kernel's tables could not be read whole")]
    Changing(#[from] atomos_netlink::Interrupted),
    /// The kernel did not answer within [`PATIENCE`].
    #[error("the kernel did not answer within {0:?}")]
    Unanswered(Duration),
    /// The wait for the kernel's answer could not be made.
    #[error("the wait for the kernel's answer could not be made")]
    Unwaited {
        /// What the loop met.
        #[source]
        source: atomos_event_loop::Error,
    },
    /// An answer was longer than the datagram it was read into.
    #[error("a datagram of the kernel's answer was longer than {DATAGRAM} bytes")]
    Cut,
}

/// The error of the call `call` refused.
fn refused(call: &'static str) -> impl FnOnce(Errno) -> Error {
    move |source| Error::Kernel { call, source }
}

/// The kernel's network followed: a socket its announcements of links and
/// routes come on, and one it is asked on.
#[derive(Debug)]
pub struct Kernel {
    announcements: OwnedFd,
    asking: OwnedFd,
    requests: Requests,
}

impl Kernel {
    /// The kernel followed: its announcements joined before anything is
    /// read, so that no change after the first reading is missed.
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] where a socket could not be made.
    pub fn followed() -> Result<Self, Error> {
        let announcements =
            socket(ROUTE, Waiting::Returns).map_err(refused("a route netlink socket"))?;
        bind(
            &announcements,
            &SocketAddrNetlink::new(0, LINK_ANNOUNCEMENTS | ROUTE_ANNOUNCEMENTS),
        )
        .map_err(refused("the announcements of links and routes"))?;
        let asking = socket(ROUTE, Waiting::Returns).map_err(refused("a route netlink socket"))?;
        bind(&asking, &SocketAddrNetlink::new(0, 0)).map_err(refused("a route netlink socket"))?;
        Ok(Self {
            announcements,
            asking,
            requests: Requests::default(),
        })
    }

    /// The socket the announcements come on, for a loop to wait on.
    #[must_use]
    pub fn announcements(&self) -> impl AsFd + '_ {
        &self.announcements
    }

    /// Whether announcements came since the last asked -- every one taken,
    /// so that the socket is not readable again for them; a queue that
    /// ran over is announcements lost, which count.
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] for any other refusal of the read.
    pub fn announced(&self) -> Result<bool, Error> {
        let mut datagram = [0_u8; 512];
        let mut came = false;
        loop {
            match recv(&self.announcements, &mut datagram, RecvFlags::DONTWAIT) {
                Ok(_) | Err(Errno::NOBUFS) => came = true,
                Err(Errno::AGAIN) => return Ok(came),
                Err(error) => return Err(refused("an announcement")(error)),
            }
        }
    }

    /// The links and routes the kernel has now.
    ///
    /// # Errors
    ///
    /// [`Error`] where the kernel refused or its answer did not read.
    pub fn observed(&mut self) -> Result<Observed, Error> {
        let mut messages = Vec::new();
        for asked in [
            RouteNetlinkMessage::GetLink(LinkMessage::default()),
            RouteNetlinkMessage::GetRoute(RouteMessage::default()),
        ] {
            let dumped = atomos_netlink::redumped(|| {
                let mut dumped = Vec::new();
                let answer = self.exchanged(&asked, flags::DUMP, |message| {
                    dumped.push(message);
                })?;
                Ok::<_, Error>((dumped, answer))
            })?;
            messages.extend(dumped);
        }
        Ok(observed(messages.iter()))
    }

    /// Whether the kernel has a route that delivers a packet to `address`.
    ///
    /// # Errors
    ///
    /// [`Error`] where the kernel refused for another reason than that no
    /// route leads there, or its answer did not read.
    pub fn reaches(&mut self, address: IpAddr) -> Result<bool, Error> {
        let mut found = None;
        let answered = self.exchanged(
            &RouteNetlinkMessage::GetRoute(lookup_message(&Lookup {
                destination: address,
                arriving: None,
                mark: None,
            })?),
            flags::ACKNOWLEDGE,
            |message| {
                if let RouteNetlinkMessage::NewRoute(message) = message {
                    found = route(&message).map(|found| (found.kind, found.link));
                }
            },
        );
        match answered {
            // A route over a link without its carrier is kept, and named,
            // by the kernel (IPv4's `linkdown`), and reaches nothing: the
            // link is asked, as `available` asks it of a default route.
            Ok(_) => match found {
                Some((kind, link)) if DELIVERING.contains(&kind) => {
                    link.map_or(Ok(true), |index| self.running(index))
                }
                _ => Ok(false),
            },
            Err(Error::Answer(refusal))
                if matches!(
                    refusal.errno(),
                    Some(errno) if errno == Errno::NETUNREACH.raw_os_error()
                        || errno == Errno::HOSTUNREACH.raw_os_error()
                ) =>
            {
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    /// Whether the link of `index` is up and has its carrier; not where it
    /// is gone.
    fn running(&mut self, index: u32) -> Result<bool, Error> {
        let asked = LinkMessage {
            index,
            ..LinkMessage::default()
        };
        let mut running = false;
        let answered = self.exchanged(
            &RouteNetlinkMessage::GetLink(asked),
            flags::ACKNOWLEDGE,
            |message| {
                if let Some(link) = link_in(&message) {
                    running = link.up && link.carrier;
                }
            },
        );
        match answered {
            Ok(_) => Ok(running),
            Err(Error::Answer(refusal)) if refusal.errno() == Some(Errno::NODEV.raw_os_error()) => {
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    /// `message` asked of the kernel with `flags`, each message of its
    /// answer handed to `each`, within [`PATIENCE`]: the answer read whole.
    #[expect(
        clippy::disallowed_methods,
        reason = "a route netlink request addressed to the kernel alone, a dump or a route's lookup, which changes nothing (ci/raw-datagram-senders.tsv)"
    )]
    fn exchanged(
        &mut self,
        message: &RouteNetlinkMessage,
        flags: u16,
        mut each: impl FnMut(RouteNetlinkMessage),
    ) -> Result<Answer, Error> {
        let request = self.requests.framed(message, flags);
        sendto(&self.asking, request.bytes(), &SocketAddrNetlink::new(0, 0))
            .map_err(refused("a request"))?;
        let mut answer = request.answer();
        let deadline = Instant::now() + PATIENCE;
        let mut datagram = vec![0_u8; DATAGRAM];
        loop {
            let size = self.received(&mut datagram, deadline)?;
            if answer.read(&datagram[..size], &mut each)? != Heard::Continues {
                return Ok(answer);
            }
        }
    }

    /// One datagram of an answer, read into `datagram` by `deadline`.
    fn received(&self, datagram: &mut [u8], deadline: Instant) -> Result<usize, Error> {
        loop {
            match recv(
                &self.asking,
                datagram,
                RecvFlags::DONTWAIT | RecvFlags::TRUNC,
            ) {
                Ok((_, whole)) if whole > datagram.len() => return Err(Error::Cut),
                Ok((size, _)) => return Ok(size),
                Err(Errno::AGAIN) => {}
                Err(error) => return Err(refused("an answer")(error)),
            }
            let left = deadline.saturating_duration_since(Instant::now());
            let ready = atomos_event_loop::ready_within(&self.asking, Interest::READ, Some(left))
                .map_err(|source| Error::Unwaited { source })?;
            if ready == Readiness::EMPTY {
                return Err(Error::Unanswered(PATIENCE));
            }
        }
    }
}

/// What `CanReach` is asked of: a host, as the call names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Host {
    /// An address, asked of the kernel.
    Address(IpAddr),
    /// The machine itself: `localhost`, or a name below it.
    Itself,
    /// Any other name, which is not looked up.
    Named,
}

impl Host {
    /// The host `text` names: an address, or a host name (RFC 1123), one
    /// final dot allowed; none where it is neither.
    #[must_use]
    pub fn named(text: &str) -> Option<Self> {
        if let Ok(address) = text.parse() {
            return Some(Self::Address(address));
        }
        let name = text.strip_suffix('.').unwrap_or(text);
        atomos_dns::name::host(name).ok()?;
        let lower = name.to_ascii_lowercase();
        Some(if lower == "localhost" || lower.ends_with(".localhost") {
            Self::Itself
        } else {
            Self::Named
        })
    }
}

#[cfg(test)]
mod tests {
    use atomos_dbus::value::Value;
    use atomos_netlink::route::{
        KernelKind, KernelLink, KernelRoute, Medium, Observed, OperationalState, UNICAST,
    };

    use super::{Connectivity, Host, Kernel, Status};

    /// A link of `index`, up and with its carrier as asked.
    fn link(index: u32, up: bool, carrier: bool) -> KernelLink {
        KernelLink {
            index,
            name: format!("card{index}"),
            hardware: None,
            kind: KernelKind::Device,
            master: None,
            parent: None,
            up,
            carrier,
            state: OperationalState::Up,
            multicast: true,
            medium: Medium::Shared,
            inet: None,
            port: None,
            permanent_address: None,
            address: None,
            bond_address: None,
        }
    }

    /// A route to `destination` of `kind` in `table`, leaving by `link`.
    fn route(destination: &str, kind: u8, table: u32, link: Option<u32>) -> KernelRoute {
        KernelRoute {
            table,
            destination: destination.parse().expect("a prefix"),
            gateway: None,
            link,
            metric: 0,
            protocol: 0,
            kind,
            congestion: None,
        }
    }

    /// Verifies: REQ-ENV-39. Technique: partition -- no route, a default
    /// route of each family on a running link, on a link down, on a link
    /// without its carrier, by no one link, in the local table, of a type
    /// that delivers nothing, and a route to one network alone. Oracle:
    /// specification -- the Network Monitor portal (version 3): available
    /// where the machine has a way to the networks beyond it,
    /// connectivity 4 "full network" then and 1 "local only" else.
    #[test]
    fn the_network_is_available_where_a_default_route_leaves_by_a_running_link() {
        let links = vec![
            link(2, true, true),
            link(3, false, false),
            link(4, true, false),
        ];
        let status = |routes: Vec<KernelRoute>| {
            Status::of(&Observed {
                links: links.clone(),
                routes,
                ..Observed::default()
            })
        };
        let full = Status {
            available: true,
            metered: false,
            connectivity: Connectivity::Full,
        };
        let local = Status {
            available: false,
            metered: false,
            connectivity: Connectivity::Local,
        };
        assert_eq!(status(Vec::new()), local);
        assert_eq!(
            status(vec![route("0.0.0.0/0", UNICAST, 254, Some(2))]),
            full
        );
        assert_eq!(status(vec![route("::/0", UNICAST, 254, Some(2))]), full);
        // A learnt network's own table is a way out as the main one is.
        assert_eq!(
            status(vec![route("0.0.0.0/0", UNICAST, 1000, Some(2))]),
            full
        );
        assert_eq!(status(vec![route("0.0.0.0/0", UNICAST, 254, None)]), full);
        assert_eq!(
            status(vec![route("0.0.0.0/0", UNICAST, 254, Some(3))]),
            local
        );
        assert_eq!(
            status(vec![route("0.0.0.0/0", UNICAST, 254, Some(4))]),
            local
        );
        // A link the kernel no longer has.
        assert_eq!(
            status(vec![route("0.0.0.0/0", UNICAST, 254, Some(9))]),
            local
        );
        assert_eq!(
            status(vec![route("0.0.0.0/0", UNICAST, 255, Some(2))]),
            local
        );
        // An unreachable default route (`RTN_UNREACHABLE`).
        assert_eq!(status(vec![route("0.0.0.0/0", 7, 254, Some(2))]), local);
        assert_eq!(
            status(vec![route("192.0.2.0/24", UNICAST, 254, Some(2))]),
            local
        );
        assert_eq!(
            [
                Connectivity::Local,
                Connectivity::Limited,
                Connectivity::Captive,
                Connectivity::Full
            ]
            .map(Connectivity::number),
            [1, 2, 3, 4]
        );
    }

    /// Verifies: REQ-ENV-39. Technique: example. Oracle: specification --
    /// `GetStatus` answers `a{sv}` of `available` (b), `metered` (b) and
    /// `connectivity` (u).
    #[test]
    fn the_status_is_answered_as_the_specification_names_its_keys() {
        let Value::Array(status) = Status {
            available: true,
            metered: false,
            connectivity: Connectivity::Full,
        }
        .wire() else {
            panic!("a dictionary");
        };
        assert_eq!(status.element().to_string(), "{sv}");
        assert_eq!(status.items().len(), 3);
        let entry = |key: &str| status.entry(key).and_then(Value::variant).cloned();
        assert_eq!(entry("available"), Some(Value::Boolean(true)));
        assert_eq!(entry("metered"), Some(Value::Boolean(false)));
        assert_eq!(entry("connectivity"), Some(Value::Uint32(4)));
    }

    /// Verifies: REQ-ENV-39. Technique: partition -- addresses of each
    /// family, the machine's own names, another name, a name with its
    /// final dot, and what is neither. Oracle: specification -- RFC 6761
    /// section 6.3 (`localhost` and the names below it are the machine),
    /// RFC 1123 section 2.1 (a host name's characters).
    #[test]
    fn a_host_is_an_address_the_machine_itself_or_a_name() {
        assert_eq!(
            Host::named("192.0.2.1"),
            Some(Host::Address("192.0.2.1".parse().expect("an address")))
        );
        assert_eq!(
            Host::named("2001:db8::1"),
            Some(Host::Address("2001:db8::1".parse().expect("an address")))
        );
        assert_eq!(Host::named("localhost"), Some(Host::Itself));
        assert_eq!(Host::named("LocalHost."), Some(Host::Itself));
        assert_eq!(Host::named("printer.localhost"), Some(Host::Itself));
        assert_eq!(Host::named("example.org"), Some(Host::Named));
        assert_eq!(Host::named("example.org."), Some(Host::Named));
        assert_eq!(Host::named("notlocalhost"), Some(Host::Named));
        for neither in ["", "a b", "-x.org", "x..org", "[::1]", "x.org.."] {
            assert_eq!(Host::named(neither), None, "{neither:?}");
        }
    }

    /// Verifies: REQ-ENV-39. Technique: error guessing -- a link the
    /// kernel does not have, and its own loopback. Oracle: observation --
    /// the kernel, which refuses a link of no index (`ENODEV`) and keeps
    /// its loopback up with its carrier.
    #[test]
    fn a_link_that_is_not_there_runs_not_and_the_loopback_runs() {
        let mut kernel = Kernel::followed().expect("the kernel's network followed");
        // An index the kernel reads as a positive one (its `ifi_index` is an
        // `int`), and no link has.
        assert!(!kernel.running(0x7fff_fff0).expect("asked"));
        assert!(kernel.running(1).expect("asked"));
    }
}
