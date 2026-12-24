// SPDX-License-Identifier: Apache-2.0

//! A DNS-SD browse (RFC 6763) over multicast DNS, asked once: a query for
//! each service's instances sent from a port of its own to the mDNS groups,
//! as a legacy unicast query (RFC 6762 section 6.7) whose answers come back
//! by unicast to that port; follow-up queries for what the answers leave
//! out; and the instances the answers describe, once nothing more is to
//! come -- a [`QUIET`] spell after the last answer, with nothing left to
//! ask -- or the window the caller gives has passed, whichever is sooner.
//!
//! **Where a query goes.** A multicast leaves by one network card, and the
//! group's route picks it where the sender names none: a laptop whose
//! full-tunnel VPN takes every route would ask the tunnel, which carries no
//! multicast; one docked, on Ethernet and Wi-Fi, would ask one of its two
//! networks; and a network of IPv6 alone would never be asked. So every
//! query is sent once out of each card of the browse's network namespace
//! that carries multicast to a network and transmits -- a frame sent out
//! of it leaves it, as the one rule of atomos says
//! ([`atomos_netlink::route::KernelLink::transmits`]) --, to [`MULTICAST`]
//! by IPv4 and to [`MULTICAST_V6`] by IPv6, each out of its card
//! (`IP_MULTICAST_IF`, `IPV6_MULTICAST_IF`) and with the hop limit RFC
//! 6762 section 11 asks of every mDNS packet.
//!
//! **A card that comes up is asked when it can be.** The kernel lists the
//! cards at the start of the browse and announces each change of one after
//! it, on a route netlink socket the browse joins before it lists them. A
//! card just brought up -- up, its carrier on -- has no queue its frames
//! leave by until the kernel's link watch has written its state, and says
//! `IFF_RUNNING` before that: a query sent out of it then is dropped, and
//! its send succeeds. So a card is asked once it transmits, at the start or
//! whenever an announcement says it came to, within the browse's window:
//! every question the browse has asked, asked out of it in turn. The link
//! watch writes a card's state before it gives the card its queue, both
//! under the routing lock, which a browse -- without `CAP_NET_ADMIN` --
//! cannot take to wait them out; a listing read between the two says a
//! card transmits whose queue is still to come. The kernel announces the
//! card only once it has its queue, so a card is asked once more when the
//! first announcement of it read after it was asked says it transmits:
//! once, not on every announcement, a query asked twice being harmless
//! (RFC 6762 section 5.2). While a card is coming up
//! ([`atomos_netlink::route::KernelLink::coming_up`]) the browse does not
//! end for quiet, and where no card transmits yet but one is coming up, it
//! waits for that one rather than end unasked; where none came to transmit
//! by the end of its window, it says so ([`Unasked::Unready`]).
//!
//! A send that fails on one card or for one family -- a card without an
//! address of the family, one gone since the list was read -- is passed
//! over and counted ([`Found::unsent`]); a query that reached none of the
//! cards it was sent out of ends the browse ([`Unasked::Unsent`]), unless
//! it was a card's that came later and others were asked. [`Browse::to`]
//! asks one address instead, and [`Browse::on`] the groups out of some
//! cards alone, at a port of a test's choosing: neither lists or watches a
//! card.
//!
//! Nothing listens before or after: the browse's two sockets, one of IPv4
//! and one of IPv6 where the machine has IPv6, each on an ephemeral port
//! of its own, join no group, are made for the browse and closed when
//! [`Browse::run`] returns (SC-2); so are its two route netlink sockets,
//! one asking the kernel for its cards and one hearing its announcements of
//! them, which reach nothing beyond the machine. None waits for a receive:
//! the browse waits for any by poll(2), until its next deadline, a signal
//! never ending the wait sooner. Every bound of SC-15 is held here: at most
//! [`INSTANCES_KEPT`] instances, a TXT record of at most [`text::LONGEST`]
//! bytes (one longer refuses its instance), at most [`QUERIES_A_SECOND`]
//! datagrams in any second from all the browses of the process together --
//! each query counted once for each card and family it goes out on, sent
//! or not --, at most [`ANSWERS_KEPT`] answers kept, and one window of
//! waiting.
//!
//! An answer is taken only from an address of the local network -- IPv4's
//! private, shared, link-local and loopback ranges, IPv6's loopback, unique
//! local and link-local ones -- and only where it answers a query of the
//! browse's own, by its identifier, each drawn at random. RFC 6762 section
//! 11 asks a receiver to check that a response came from the link, by its
//! source address or by an IP TTL of 255; the TTL a datagram arrived with
//! is a control message of `recvmsg(2)`, which the standard library's
//! sockets do not read, so the source address is what is checked.
//!
//! What the answers say is decided by [`instances`] and [`missing`], pure
//! functions of the messages: each choice among several records -- of
//! services, texts, spellings of a name -- is made by an order of its own,
//! so that the order the answers came in reaches no result. A browse
//! gathers its answers as they come, each once, into what they say.

use std::cmp::{Ordering, Reverse};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::os::fd::OwnedFd;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use atomos_cryptography::random;
use atomos_dns::message::{
    CLASS_IN, Data, Flag, Message, Question, TYPE_A, TYPE_AAAA, TYPE_PTR, TYPE_SRV, TYPE_TXT,
};
use atomos_dns::name::Name;
use atomos_netlink::route::{self, KernelLink, LINK_ANNOUNCEMENTS};
use atomos_netlink::{Answer, Heard, LinkMessage, Requests, RouteNetlinkMessage};
use atomos_syscall::event::{self, PollFd, PollFlags};
use atomos_syscall::fs::{self, OFlags};
use atomos_syscall::net::netlink::{self, SocketAddrNetlink};
use atomos_syscall::net::{self, AddressFamily, RecvFlags, SocketType, Waiting, sockopt};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

use crate::message;
use crate::text::{self, Text};

/// The port of multicast DNS.
pub const PORT: u16 = 5353;
/// The group multicast DNS is spoken on over IPv4 (RFC 6762 section 3).
pub const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
/// The group multicast DNS is spoken on over IPv6, of the link's scope (RFC
/// 6762 section 3).
pub const GROUP_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);
/// Where an mDNS query over IPv4 goes: [`GROUP`], port [`PORT`].
pub const MULTICAST: SocketAddr = SocketAddr::V4(SocketAddrV4::new(GROUP, PORT));
/// Where an mDNS query over IPv6 goes: [`GROUP_V6`], port [`PORT`], out of
/// the card a browse names.
pub const MULTICAST_V6: SocketAddr = SocketAddr::V6(SocketAddrV6::new(GROUP_V6, PORT, 0, 0));
/// The window a browse is given where its caller knows no better: a
/// responder answers a query for a shared record within 20 to 120 ms (RFC
/// 6762 section 6), and a second and a half leaves room for the follow-up
/// rounds after it.
pub const WINDOW: Duration = Duration::from_millis(1_500);
/// How long a browse waits after its last answer, with nothing left to ask,
/// before it ends: twice the longest a responder delays an answer to a
/// shared record (RFC 6762 section 6, 120 ms), and a little more.
pub const QUIET: Duration = Duration::from_millis(250);
/// The most instances a browse keeps, the first by name (SC-15).
pub const INSTANCES_KEPT: usize = 64;
/// The most datagrams of queries the browses of a process send together in
/// any second (SC-15).
pub const QUERIES_A_SECOND: usize = 10;
/// The most answers a browse keeps; more are passed over, so that a flood
/// holds no more memory than this many of the largest message.
pub const ANSWERS_KEPT: usize = 256;

/// The largest mDNS message, its headers counted (RFC 6762 section 17).
const LONGEST_DATAGRAM: usize = 9_000;
/// The most bytes of one query: what an Ethernet frame carries of UDP over
/// IPv4, so that no query is fragmented.
const LONGEST_QUERY: usize = 1_472;
/// A message's header, before its questions.
const HEADER: usize = 12;
/// The span [`QUERIES_A_SECOND`] counts in.
const PACE: Duration = Duration::from_secs(1);
/// The hop limit of a query, as RFC 6762 section 11 asks of every mDNS
/// packet.
const HOP_LIMIT: u32 = 255;
/// The most the kernel puts in one datagram of a dump (`netlink_dump`,
/// `SKB_WITH_OVERHEAD(32768)`).
const DUMP_DATAGRAM: usize = 32 * 1024;

/// The queries every browse of this process has sent in the last
/// [`PACE`]: the scan service browses once for each caller, and the bound
/// is the machine's on its network, not one browse's.
static QUERIES: Mutex<Pace> = Mutex::new(Pace {
    sent: VecDeque::new(),
});

/// One service instance found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instance {
    /// Its full name: instance, service and domain.
    pub name: Name,
    /// Its first label as text, the instance's name for a person.
    pub instance: String,
    /// The service it was found as, as the caller spelled it.
    pub service: Name,
    /// The host it is on.
    pub host: Name,
    /// The port it listens on.
    pub port: u16,
    /// The host's addresses, sorted, each once: IPv4 before IPv6.
    pub addresses: Vec<IpAddr>,
    /// Its TXT record's pairs; none where no TXT record was heard.
    pub text: Text,
}

/// What a browse found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The complete instances, by name.
    pub instances: Vec<Instance>,
    /// How many datagrams were passed over: no message, not from the
    /// responder's port or the local network, no answer to a query sent,
    /// or beyond a bound.
    pub passed_over: usize,
    /// How many datagrams of queries could not be sent, each to a group out
    /// of one card or to the one address asked: the card has no address of
    /// the family, is gone, or the machine has no IPv6.
    pub unsent: usize,
}

/// Why a browse could not ask.
#[derive(Debug, thiserror::Error)]
pub enum Unasked {
    /// No socket could be made, or made ready, to ask from.
    #[error("no socket could be made to ask on")]
    Unbound {
        /// What the kernel said.
        source: std::io::Error,
    },
    /// The machine's network cards could not be listed.
    #[error("the network cards could not be listed")]
    Unlisted {
        /// What the kernel said.
        source: std::io::Error,
    },
    /// No card that carries multicast to a network transmits, and none is
    /// coming up -- at the start, or by the end of the window, where none
    /// came to transmit: there is no network to ask.
    #[error("no network: no card carries multicast to one")]
    Unreachable,
    /// No card that carries multicast to a network came to transmit within
    /// the window, and one is still coming up: the network is not ready
    /// yet.
    #[error("the network is not ready yet: a card is still coming up")]
    Unready,
    /// No randomness for a query's identifier.
    #[error("no identifier could be drawn for a query")]
    Unavailable {
        /// What the generator said.
        #[from]
        source: random::Unavailable,
    },
    /// A query could not be written: never, for the queries a browse packs,
    /// and said rather than assumed.
    #[error("a query could not be written")]
    Unwritten {
        /// What the writer refused.
        #[from]
        source: atomos_dns::Error,
    },
    /// A query could not be sent to any group out of any card, or to the
    /// one address asked.
    #[error("a query could not be sent")]
    Unsent {
        /// What the kernel said of the last place it was sent to.
        source: std::io::Error,
    },
    /// A socket failed while the browse waited for answers.
    #[error("an answer could not be received")]
    Unheard {
        /// What the kernel said.
        source: std::io::Error,
    },
}

impl Unasked {
    /// The cards not listed, for what the kernel said.
    fn unlisted(source: std::io::Error) -> Self {
        Self::Unlisted { source }
    }

    /// No answer received, for what the kernel said.
    fn unheard(source: std::io::Error) -> Self {
        Self::Unheard { source }
    }
}

/// A browse for the instances of some services.
#[derive(Debug, Clone)]
pub struct Browse {
    services: Vec<Name>,
    window: Duration,
    asked: Asked,
}

/// Whom a browse asks.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Asked {
    /// The mDNS groups, at `port`, out of the cards of `interfaces` by
    /// index -- of every card that carries multicast to a network and
    /// transmits, as it comes to, where it names none.
    Groups {
        interfaces: Option<Vec<u32>>,
        port: u16,
    },
    /// One address alone.
    Alone(SocketAddr),
}

/// Where one datagram of a query goes: an address, and the card it leaves
/// by where the address is a group's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Destination {
    address: SocketAddr,
    interface: Option<u32>,
}

/// A query to send: its questions, where each datagram of it goes, and
/// whether those were every place the browse asked when it was made -- a
/// query that reaches none of them ends the browse; one of a card that came
/// later and reaches nothing is passed over, the others asked.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pending {
    questions: Vec<Question>,
    to: Vec<Destination>,
    everywhere: bool,
}

/// A query on its way to every destination, one at a time as the pace
/// lets each go.
#[derive(Debug)]
struct Outgoing {
    /// The query.
    bytes: Vec<u8>,
    /// Which destination is next.
    next: usize,
    /// Whether one was reached.
    reached: bool,
    /// Why the last destination that could not be reached was not.
    failure: Option<std::io::Error>,
}

impl Browse {
    /// A browse for the instances of `services`, asked of the mDNS groups
    /// out of every card that carries multicast, and waiting at most
    /// `window` for answers.
    #[must_use]
    pub fn new(services: Vec<Name>, window: Duration) -> Self {
        Self {
            services,
            window,
            asked: Asked::Groups {
                interfaces: None,
                port: PORT,
            },
        }
    }

    /// The same browse asked of `destination` alone, a test's responder on
    /// the loopback, from the socket of its family: an answer is taken only
    /// from there. A group's own address, [`MULTICAST`] or
    /// [`MULTICAST_V6`], is the browse of the groups [`Browse::new`] makes.
    #[must_use]
    pub fn to(self, destination: SocketAddr) -> Self {
        let asked = if destination == MULTICAST || destination == MULTICAST_V6 {
            Asked::Groups {
                interfaces: None,
                port: PORT,
            }
        } else {
            Asked::Alone(destination)
        };
        Self { asked, ..self }
    }

    /// The same browse asked of the groups out of the cards of
    /// `interfaces` alone, by index -- a loopback among them, which the
    /// browse of every card passes over -- and at `port` rather than 5353:
    /// a test's responders, joined to the groups there, never the
    /// network's. An answer is taken only from that port.
    #[must_use]
    pub fn on(self, interfaces: Vec<u32>, port: u16) -> Self {
        Self {
            asked: Asked::Groups {
                interfaces: Some(interfaces),
                port,
            },
            ..self
        }
    }

    /// The browse, run: its sockets made, the cards it asks on listed, the
    /// questions for each service's instances sent, answers received and
    /// follow-up questions sent for what they leave out, each question once
    /// and every datagram paced with every other browse's; then the
    /// complete instances, once a [`QUIET`] spell followed the last answer
    /// with nothing left to ask, or the window passed. An answer is taken
    /// only from the groups' port -- or from the destination [`Browse::to`]
    /// set -- of an address of the local network, and only where it is a
    /// response to a query sent here; every other datagram is passed over
    /// and counted.
    ///
    /// # Errors
    ///
    /// [`Unasked`] where the sockets could not be made or the cards listed,
    /// no card can be asked -- none there, or none come to transmit within
    /// the window while one is still coming up --, no identifier drawn, a
    /// query not written or sent anywhere, or a socket failed while the
    /// browse waited.
    pub fn run(&self) -> Result<Found, Unasked> {
        let sockets = Sockets::made().map_err(|source| Unasked::Unbound { source })?;
        let mut watching = match self.asked {
            Asked::Groups {
                interfaces: None,
                port,
            } => Some(Watching::started(port)?),
            _ => None,
        };
        let listed = watching.as_ref().map_or_else(Vec::new, |watching| {
            watching.joined.asked_on.iter().copied().collect()
        });
        let destinations = self.destinations(&listed);
        if destinations.is_empty() && !watching.as_ref().is_some_and(|watching| watching.coming) {
            return Err(Unasked::Unreachable);
        }
        let deadline = Instant::now() + self.window;
        let mut asking = Asking::new(&self.services, &destinations);
        let mut outgoing: Option<Outgoing> = None;
        let mut unsent = 0;
        let mut datagram = vec![0; LONGEST_DATAGRAM + 1];
        loop {
            let now = Instant::now();
            let quiet =
                asking.quiet_from(watching.as_ref().is_some_and(|watching| watching.coming));
            if now >= deadline || quiet.is_some_and(|at| now >= at) {
                break;
            }
            let mut wake = quiet.map_or(deadline, |at| at.min(deadline));
            if !asking.pending.is_empty() {
                match pace().claimed(now) {
                    None => {
                        unsent += sent_on(&sockets, &mut asking, &mut outgoing)?;
                        continue;
                    }
                    Some(at) => wake = wake.min(at),
                }
            }
            sockets
                .waited(
                    wake,
                    watching
                        .as_ref()
                        .map(|watching| &watching.cards.announcements),
                )
                .map_err(Unasked::unheard)?;
            if let Some(watching) = watching.as_mut() {
                watching.heard(&mut asking)?;
            }
            for socket in sockets.listening() {
                if let Some((length, from)) =
                    received(socket, &mut datagram).map_err(Unasked::unheard)?
                {
                    match self.answer(&datagram[..length], from, &asking) {
                        Some(message) => asking.heard(&message, Instant::now()),
                        None => asking.passed_over += 1,
                    }
                }
            }
        }
        ended(
            Found {
                instances: asking.said.instances(),
                passed_over: asking.passed_over,
                unsent,
            },
            !asking.destinations.is_empty(),
            watching.as_ref().is_some_and(|watching| watching.coming),
        )
    }

    /// Where each query goes: the one address asked; or each group, IPv4's
    /// and IPv6's, out of each card asked on -- those named, or those
    /// `listed`.
    fn destinations(&self, listed: &[u32]) -> Vec<Destination> {
        let (interfaces, port) = match &self.asked {
            Asked::Alone(address) => {
                return vec![Destination {
                    address: *address,
                    interface: None,
                }];
            }
            Asked::Groups {
                interfaces: Some(named),
                port,
            } => (named.as_slice(), *port),
            Asked::Groups {
                interfaces: None,
                port,
            } => (listed, *port),
        };
        interfaces
            .iter()
            .flat_map(|interface| out_of(*interface, port))
            .collect()
    }

    /// The message `datagram` from `from` is, where it is an answer to take:
    /// from the groups' port or the destination, of the local network,
    /// within the bounds of a message and of the answers kept, and a
    /// response to one of the queries sent.
    fn answer(&self, datagram: &[u8], from: SocketAddr, asking: &Asking) -> Option<Message> {
        let responder = match &self.asked {
            Asked::Groups { port, .. } => from.port() == *port,
            Asked::Alone(address) => from == *address,
        };
        if !responder
            || !on_link(from.ip())
            || datagram.len() > LONGEST_DATAGRAM
            || asking.kept >= ANSWERS_KEPT
        {
            return None;
        }
        let message = message::read(datagram).ok()?;
        (message.flags.has(Flag::Response) && asking.sent.contains(&message.id)).then_some(message)
    }
}

/// The browse's sockets: one of IPv4, and one of IPv6 where the machine
/// has IPv6 -- why not, where it has not.
#[derive(Debug)]
struct Sockets {
    four: UdpSocket,
    six: Result<UdpSocket, Errno>,
}

impl Sockets {
    /// The sockets, each on an ephemeral port of its own.
    fn made() -> Result<Self, std::io::Error> {
        Ok(Self {
            four: bound(AddressFamily::INET)?,
            six: bound(AddressFamily::INET6),
        })
    }

    /// `query` sent to `destination`, from the socket of its family and
    /// out of its card where it names one.
    fn sent(&self, query: &[u8], destination: Destination) -> Result<(), std::io::Error> {
        let socket = match destination.address {
            SocketAddr::V4(_) => &self.four,
            SocketAddr::V6(_) => self
                .six
                .as_ref()
                .map_err(|error| std::io::Error::from(*error))?,
        };
        if let Some(interface) = destination.interface {
            match destination.address {
                SocketAddr::V4(_) => {
                    sockopt::set_ip_multicast_if(socket, interface, Ipv4Addr::UNSPECIFIED)
                }
                SocketAddr::V6(_) => sockopt::set_ipv6_multicast_if(socket, interface),
            }?;
        }
        socket.send_to(query, destination.address).map(drop)
    }

    /// The sockets answers come on.
    fn listening(&self) -> Vec<&UdpSocket> {
        std::iter::once(&self.four)
            .chain(self.six.as_ref().ok())
            .collect()
    }

    /// The sockets waited for -- and `announcements`, where the browse
    /// hears the kernel's of its cards -- until a datagram is on one, or
    /// `until` has passed, a signal never ending the wait sooner.
    fn waited(
        &self,
        until: Instant,
        announcements: Option<&OwnedFd>,
    ) -> Result<(), std::io::Error> {
        let sockets = self.listening();
        let mut waited: Vec<PollFd<'_>> = sockets
            .iter()
            .map(|socket| PollFd::new(*socket, PollFlags::IN))
            .chain(announcements.map(|socket| PollFd::new(socket, PollFlags::IN)))
            .collect();
        waited_out(until, |left| {
            event::poll(&mut waited, Some(&timespec(left)))
        })?;
        Ok(())
    }
}

/// A socket of `family` on an ephemeral port of its own, its multicast sent
/// with the hop limit RFC 6762 section 11 asks for, IPv6's taking IPv6
/// alone, and none of its calls waiting. It joins no group: only what is
/// sent to its port reaches it.
fn bound(family: AddressFamily) -> Result<UdpSocket, Errno> {
    let socket = net::socket(family, SocketType::DGRAM, None)?;
    if family == AddressFamily::INET {
        sockopt::set_ip_multicast_ttl(&socket, HOP_LIMIT)?;
        net::bind(&socket, &SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))?;
    } else {
        sockopt::set_ipv6_v6only(&socket, true)?;
        sockopt::set_ipv6_multicast_hops(&socket, HOP_LIMIT)?;
        net::bind(&socket, &SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0))?;
    }
    fs::fcntl_setfl(&socket, OFlags::NONBLOCK)?;
    Ok(UdpSocket::from(socket))
}

/// One datagram of the query at the front of `asking`'s sent to its next
/// destination, the query begun in `outgoing` where none is under way:
/// how many datagrams could not be sent, nought or one. A query is done
/// once each of its destinations was tried, and leaves the queue.
///
/// # Errors
///
/// [`Unasked`] where no identifier could be drawn or the query written,
/// or where a query sent everywhere the browse asked reached none of it.
fn sent_on(
    sockets: &Sockets,
    asking: &mut Asking,
    outgoing: &mut Option<Outgoing>,
) -> Result<usize, Unasked> {
    let Some(query) = asking.pending.front() else {
        return Ok(0);
    };
    let mut sending = if let Some(sending) = outgoing.take() {
        sending
    } else {
        let id = identifier(&asking.sent, random::public_array::<2>)?;
        asking.sent.insert(id);
        Outgoing {
            bytes: message::query(id, &query.questions)?,
            next: 0,
            reached: false,
            failure: None,
        }
    };
    let unsent = match sockets.sent(&sending.bytes, query.to[sending.next]) {
        Ok(()) => {
            sending.reached = true;
            0
        }
        Err(error) => {
            sending.failure = Some(error);
            1
        }
    };
    sending.next += 1;
    if sending.next < query.to.len() {
        *outgoing = Some(sending);
    } else if query.everywhere
        && !sending.reached
        && let Some(source) = sending.failure
    {
        return Err(Unasked::Unsent { source });
    } else {
        asking.pending.pop_front();
    }
    Ok(unsent)
}

/// The cards of a browse of every card, watched while it runs: the kernel
/// asked and heard ([`Cards`]), the port the groups are asked at, each card
/// asked on so far, and whether one is coming up.
#[derive(Debug)]
struct Watching {
    cards: Cards,
    port: u16,
    joined: Joined,
    coming: bool,
}

impl Watching {
    /// The cards watched from the start of a browse at `port`, and listed:
    /// those that transmit are the first asked on.
    fn started(port: u16) -> Result<Self, Unasked> {
        let mut cards = Cards::watched().map_err(Unasked::unlisted)?;
        let listed = cards.listed().map_err(Unasked::unlisted)?;
        let mut joined = Joined::default();
        joined.listed(&listed.ready);
        Ok(Self {
            cards,
            port,
            joined,
            coming: listed.coming,
        })
    }

    /// What the kernel announced since the last wait, read: each card asked
    /// on whose first announcement since says it transmits asked once
    /// more; and where it announced anything, the cards listed again, and
    /// each that came to transmit joined to where `asking`'s queries go.
    fn heard(&mut self, asking: &mut Asking) -> Result<(), Unasked> {
        let announced = self.cards.announced();
        if !announced.came {
            return Ok(());
        }
        for index in self.joined.announced(&announced.links) {
            asking.again(&out_of(index, self.port));
        }
        let listed = relisted(self.cards.listed(), self.coming)?;
        self.coming = listed.coming;
        for index in self.joined.listed(&listed.ready) {
            asking.joined(&out_of(index, self.port));
        }
        Ok(())
    }
}

/// The cards a browse of every card asks on, by index, and those of them
/// whose first announcement since they were asked is still to be read.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Joined {
    asked_on: BTreeSet<u32>,
    unannounced: BTreeSet<u32>,
}

impl Joined {
    /// Of the cards a listing says are `ready`, those not asked on before:
    /// asked on from now, their first announcement awaited.
    fn listed(&mut self, ready: &[u32]) -> Vec<u32> {
        let mut new = Vec::new();
        for &index in ready {
            if self.asked_on.insert(index) {
                self.unannounced.insert(index);
                new.push(index);
            }
        }
        new
    }

    /// Of the cards the kernel announced as `links` say them, those asked
    /// on whose first announcement since this is, and says they transmit:
    /// to be asked once more, their queue now given. Any later announcement
    /// of them asks nothing.
    fn announced(&mut self, links: &[KernelLink]) -> Vec<u32> {
        let mut again = Vec::new();
        for link in links {
            if self.unannounced.remove(&link.index) && link.multicast && link.transmits() {
                again.push(link.index);
            }
        }
        again
    }
}

/// How a browse ends once its window passed or it fell quiet: with what it
/// `found`, where it was asked anywhere (`asked`); where it was asked
/// nowhere, the network not ready yet where a card is still `coming` up,
/// and none there otherwise.
fn ended(found: Found, asked: bool, coming: bool) -> Result<Found, Unasked> {
    match (asked, coming) {
        (true, _) => Ok(found),
        (false, true) => Err(Unasked::Unready),
        (false, false) => Err(Unasked::Unreachable),
    }
}

/// A listing of the cards while a browse runs, as the browse takes it: the
/// cards it says; where the kernel changed them during every dump of it --
/// a storm, whose announcements, queued while it was dumped, list them
/// again at the next wait -- no card new, and one still `coming` up where
/// one was, the browse going on with the cards it asks on meanwhile
/// ([`atomos_netlink::DUMPS`]); and its end where the kernel could not be
/// asked.
fn relisted(listing: Result<Listed, std::io::Error>, coming: bool) -> Result<Listed, Unasked> {
    match listing {
        Ok(listed) => Ok(listed),
        Err(storm)
            if storm.get_ref().is_some_and(
                <dyn std::error::Error + Send + Sync>::is::<atomos_netlink::Interrupted>,
            ) =>
        {
            Ok(Listed {
                ready: Vec::new(),
                coming,
            })
        }
        Err(source) => Err(Unasked::unlisted(source)),
    }
}

/// Where a query goes out of the card `interface`: each group, IPv4's and
/// IPv6's, at `port`.
fn out_of(interface: u32, port: u16) -> Vec<Destination> {
    [MULTICAST, MULTICAST_V6]
        .map(|mut group| {
            group.set_port(port);
            Destination {
                address: group,
                interface: Some(interface),
            }
        })
        .to_vec()
}

/// The cards of the browse's network namespace, as the kernel says them:
/// a route netlink socket that asks for them, and one that hears the
/// kernel's announcements of their changes, joined before the first ask so
/// that no change falls between the two.
#[derive(Debug)]
struct Cards {
    /// The kernel's announcements of links, read without a wait.
    announcements: OwnedFd,
    /// Where the cards are asked for.
    kernel: OwnedFd,
    /// The asks' numbers.
    requests: Requests,
    /// What one datagram of either socket is read into.
    datagram: Vec<u8>,
}

/// What the kernel announced since its announcements were last read:
/// whether anything came -- a datagram, or the word that some were lost --
/// and each link it announced, as it said it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Announced {
    came: bool,
    links: Vec<KernelLink>,
}

/// What a listing of the cards says: those a browse asks on, by index --
/// each that carries multicast to a network and transmits -- and whether
/// one that carries multicast is coming up.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Listed {
    ready: Vec<u32>,
    coming: bool,
}

impl Listed {
    /// What `links` say.
    fn of(links: &[KernelLink]) -> Self {
        Self {
            ready: links
                .iter()
                .filter(|link| link.multicast && link.transmits())
                .map(|link| link.index)
                .collect(),
            coming: links.iter().any(|link| link.multicast && link.coming_up()),
        }
    }
}

impl Cards {
    /// The two sockets, the announcements of links joined.
    fn watched() -> Result<Self, std::io::Error> {
        let announcements = netlink::socket(netlink::ROUTE, Waiting::Returns)?;
        net::bind(
            &announcements,
            &SocketAddrNetlink::new(0, LINK_ANNOUNCEMENTS),
        )?;
        Ok(Self {
            announcements,
            kernel: netlink::socket(netlink::ROUTE, Waiting::Blocks)?,
            requests: Requests::default(),
            datagram: vec![0; DUMP_DATAGRAM],
        })
    }

    /// The cards as the kernel says them now, asked again where it changed
    /// them while it said them ([`atomos_netlink::redumped`]).
    fn listed(&mut self) -> Result<Listed, std::io::Error> {
        let links = atomos_netlink::redumped(|| self.dumped())?;
        Ok(Listed::of(&links))
    }

    /// One dump of every link, and the answer it was read by. The kernel
    /// queues the first part of a dump within the `sendto` that asks for it
    /// and each further part within the receive before it, so no receive
    /// waits for more than the kernel queued.
    fn dumped(&mut self) -> Result<(Vec<KernelLink>, Answer), std::io::Error> {
        let request = self.requests.framed(
            RouteNetlinkMessage::GetLink(LinkMessage::default()),
            atomos_netlink::NLM_F_DUMP,
        );
        net::sendto(&self.kernel, request.bytes(), &SocketAddrNetlink::new(0, 0))?;
        let mut answer = request.answer();
        let mut links = Vec::new();
        loop {
            let (length, _) = net::recv(&self.kernel, &mut self.datagram, RecvFlags::empty())?;
            let heard = answer
                .read(&self.datagram[..length], |message| {
                    links.extend(route::link_in(&message));
                })
                .map_err(std::io::Error::from)?;
            if heard != Heard::Continues {
                return Ok((links, answer));
            }
        }
    }

    /// What the kernel announced since this was last asked: every
    /// announcement waiting read away, each a reason to list the cards
    /// again, and the links it says. One that cannot be read, or the word
    /// that some were lost (`ENOBUFS`), is still a reason; whatever else
    /// the socket says ends the reading, and the next wait reads on.
    fn announced(&mut self) -> Announced {
        let mut announced = Announced::default();
        loop {
            match net::recv(&self.announcements, &mut self.datagram, RecvFlags::DONTWAIT) {
                Ok((length, _)) => {
                    announced.came = true;
                    let _ = Answer::announcements().read(&self.datagram[..length], |message| {
                        announced.links.extend(route::link_in(&message));
                    });
                }
                Err(error) => {
                    announced.came |= error == Errno::NOBUFS;
                    return announced;
                }
            }
        }
    }
}

/// `wait` given what is left until `until`, and given it again where a
/// signal interrupted it: what it answered otherwise.
fn waited_out<T>(
    until: Instant,
    mut wait: impl FnMut(Duration) -> Result<T, Errno>,
) -> Result<T, Errno> {
    loop {
        match wait(until.saturating_duration_since(Instant::now())) {
            Err(Errno::INTR) => {}
            answered => return answered,
        }
    }
}

/// `length` as poll(2) takes it; a length beyond what it holds, as long as
/// it holds.
fn timespec(length: Duration) -> Timespec {
    Timespec {
        tv_sec: i64::try_from(length.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: i64::from(length.subsec_nanos()),
    }
}

/// What came on `socket`, which does not wait: a datagram's length and
/// sender, or none where nothing did -- the other socket's datagram ended
/// the wait, or one poll(2) said was there was found gone, its checksum
/// wrong.
fn received(
    socket: &UdpSocket,
    datagram: &mut [u8],
) -> Result<Option<(usize, SocketAddr)>, std::io::Error> {
    match socket.recv_from(datagram) {
        Err(error) if error.kind() == ErrorKind::WouldBlock => Ok(None),
        received => received.map(Some),
    }
}

/// Where a browse is: what it heard and what it still has to ask.
#[derive(Debug)]
struct Asking {
    /// What the answers kept say.
    said: Said,
    /// How many answers were kept.
    kept: usize,
    /// When the last was kept; none before the first.
    last: Option<Instant>,
    /// Whether what the answers say leaves a question open, asked or not.
    open: bool,
    /// Every question asked or to be asked.
    asked: BTreeSet<Question>,
    /// Every place a query goes: each group out of each card asked on so
    /// far, or the one address asked.
    destinations: Vec<Destination>,
    /// The queries still to send.
    pending: VecDeque<Pending>,
    /// The identifiers of the queries sent.
    sent: BTreeSet<u16>,
    /// How many datagrams were passed over.
    passed_over: usize,
}

impl Asking {
    /// A browse for `services` that has heard nothing: the question for
    /// each service's instances to send to every one of `destinations` --
    /// none yet where no card transmits, the questions waiting for the
    /// first that comes to ([`Asking::joined`]).
    fn new(services: &[Name], destinations: &[Destination]) -> Self {
        let asked: BTreeSet<Question> = services
            .iter()
            .map(|service| question(service, TYPE_PTR))
            .collect();
        let mut asking = Self {
            said: Said::new(services),
            kept: 0,
            last: None,
            open: false,
            asked: BTreeSet::new(),
            destinations: Vec::new(),
            pending: VecDeque::new(),
            sent: BTreeSet::new(),
            passed_over: 0,
        };
        asking.asked = asked;
        asking.joined(destinations);
        asking
    }

    /// `places`, a card that came to transmit, joined to where queries go:
    /// every question asked so far, asked there in turn.
    fn joined(&mut self, places: &[Destination]) {
        if places.is_empty() {
            return;
        }
        self.destinations.extend(places.iter().copied());
        let everywhere = self.destinations.len() == places.len();
        self.queued(places, everywhere);
    }

    /// `places`, a card asked on already, asked every question asked so
    /// far once more: where its first asking may have gone out before its
    /// queue was given. A query that reaches none of it ends nothing.
    fn again(&mut self, places: &[Destination]) {
        self.queued(places, false);
    }

    /// Every question asked so far, queued for `places`; `everywhere`
    /// where they are all the browse asks on.
    fn queued(&mut self, places: &[Destination], everywhere: bool) {
        self.pending.extend(
            batches(self.asked.iter().cloned())
                .into_iter()
                .map(|questions| Pending {
                    questions,
                    to: places.to_vec(),
                    everywhere,
                }),
        );
    }

    /// `message` kept, heard `at`: what it says gathered, and the questions
    /// it leaves open that were never asked put in queries to send.
    fn heard(&mut self, message: &Message, at: Instant) {
        self.said.add(message);
        self.kept += 1;
        self.last = Some(at);
        let missing = self.said.missing();
        self.open = !missing.is_empty();
        let new: Vec<Question> = missing
            .into_iter()
            .filter(|question| self.asked.insert(question.clone()))
            .collect();
        let to = self.destinations.clone();
        self.pending
            .extend(batches(new).into_iter().map(|questions| Pending {
                questions,
                to: to.clone(),
                everywhere: true,
            }));
    }

    /// When the browse may end for quiet, if nothing more comes: a
    /// [`QUIET`] spell after its last answer, where nothing is left to
    /// send or ask; none before an answer, while something is, or while a
    /// card is `coming` up, which is asked once it transmits, within the
    /// window.
    fn quiet_from(&self, coming: bool) -> Option<Instant> {
        if coming || self.open || !self.pending.is_empty() {
            return None;
        }
        self.last.map(|last| last + QUIET)
    }
}

/// The pace every browse of this process sends by. A lock poisoned by a
/// panic elsewhere is taken as it is: the times it holds are times still.
fn pace() -> MutexGuard<'static, Pace> {
    QUERIES.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether `address` is of the local network, where an answer may come
/// from (RFC 6762 section 11): IPv4's private networks (RFC 1918), its
/// shared address space (100.64.0.0/10, RFC 6598), link-local and loopback;
/// IPv6's loopback, unique local (`fc00::/7`, RFC 4193) and link-local
/// (`fe80::/10`) addresses.
fn on_link(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            let [first, second, ..] = address.octets();
            let shared = first == 100 && second & 0xC0 == 64;
            address.is_private() || shared || address.is_link_local() || address.is_loopback()
        }
        IpAddr::V6(address) => {
            let first = address.segments()[0];
            address.is_loopback() || first & 0xFE00 == 0xFC00 || first & 0xFFC0 == 0xFE80
        }
    }
}

/// A query's identifier, from `draw`: drawn again while it is zero, which a
/// legacy unicast query must not have (RFC 6762 section 6.7), or one of a
/// query `sent` already, so that an answer names one query.
fn identifier(
    sent: &BTreeSet<u16>,
    mut draw: impl FnMut() -> Result<[u8; 2], random::Unavailable>,
) -> Result<u16, random::Unavailable> {
    loop {
        let id = u16::from_be_bytes(draw()?);
        if id != 0 && !sent.contains(&id) {
            return Ok(id);
        }
    }
}

/// The question for the records of `kind` of `name`, in the internet's
/// class.
fn question(name: &Name, kind: u16) -> Question {
    Question {
        name: name.clone(),
        kind,
        class: CLASS_IN,
    }
}

/// `questions` in queries of at most [`LONGEST_QUERY`] bytes each, in
/// their order.
fn batches(questions: impl IntoIterator<Item = Question>) -> Vec<Vec<Question>> {
    let mut batches: Vec<Vec<Question>> = Vec::new();
    let mut length = 0;
    for question in questions {
        let size = question.name.wire_length() + 4;
        match batches.last_mut() {
            Some(batch) if length + size <= LONGEST_QUERY => {
                batch.push(question);
                length += size;
            }
            _ => {
                batches.push(vec![question]);
                length = HEADER + size;
            }
        }
    }
    batches
}

/// When queries may go: no more than [`QUERIES_A_SECOND`] in any [`PACE`].
#[derive(Debug, Default)]
struct Pace {
    sent: VecDeque<Instant>,
}

impl Pace {
    /// A query let go at `now` and counted, where the bound allows it:
    /// none; otherwise when the next may go.
    fn claimed(&mut self, now: Instant) -> Option<Instant> {
        while self
            .sent
            .front()
            .is_some_and(|at| now.saturating_duration_since(*at) >= PACE)
        {
            self.sent.pop_front();
        }
        if self.sent.len() < QUERIES_A_SECOND {
            self.sent.push_back(now);
            return None;
        }
        self.sent.front().map(|oldest| *oldest + PACE)
    }
}

/// Where an instance's service record says it is.
#[derive(Debug, Clone)]
struct Located {
    priority: u16,
    weight: u16,
    port: u16,
    target: Name,
}

impl Located {
    /// Which of two is taken, the lesser: the lower priority, then the
    /// greater weight (RFC 2782), then the port and the host's spelling.
    fn order(&self, other: &Self) -> Ordering {
        (self.priority, Reverse(self.weight), self.port)
            .cmp(&(other.priority, Reverse(other.weight), other.port))
            .then_with(|| message::spelling_order(&self.target, &other.target))
    }
}

/// What the answers of some messages say, every record of the internet's
/// class that is not said to be gone (a TTL of zero, RFC 6762 section
/// 10.1) from their answers and additional records.
#[derive(Debug)]
struct Said {
    /// The services browsed for, the one preferred first.
    services: Vec<Name>,
    /// Each instance a pointer of a service names: its spelling first in
    /// [`message::spelling_order`], and its service as asked.
    instances: BTreeMap<Name, (Name, Name)>,
    /// Each instance's service record, the least in [`Located::order`].
    located: BTreeMap<Name, Located>,
    /// Each instance's TXT record, the least by its strings, read.
    texts: BTreeMap<Name, (Vec<Vec<u8>>, Text)>,
    /// The instances one of whose TXT records is longer than kept.
    refused: BTreeSet<Name>,
    /// Each host's addresses.
    addresses: BTreeMap<Name, BTreeSet<IpAddr>>,
}

impl Said {
    /// Nothing yet said of the instances of `services`.
    fn new(services: &[Name]) -> Self {
        Self {
            services: services.to_vec(),
            instances: BTreeMap::new(),
            located: BTreeMap::new(),
            texts: BTreeMap::new(),
            refused: BTreeSet::new(),
            addresses: BTreeMap::new(),
        }
    }

    /// What `messages` say of the instances of `services`.
    fn of(messages: &[Message], services: &[Name]) -> Self {
        let mut said = Self::new(services);
        for message in messages {
            said.add(message);
        }
        said
    }

    /// What `message` says of the instances of the services, gathered with
    /// what was said before: nothing, where it is no response.
    fn add(&mut self, message: &Message) {
        if !message.flags.has(Flag::Response) {
            return;
        }
        let records = message
            .answers
            .iter()
            .chain(&message.additionals)
            .filter(|record| record.multicast_class() == CLASS_IN && record.ttl > 0);
        for record in records {
            let owner = record.name.clone();
            match &record.data {
                Data::Pointer(instance) => {
                    let service = self.services.iter().find(|service| {
                        **service == record.name && message::is_instance_of(instance, service)
                    });
                    if let Some(service) = service {
                        let named = (instance.clone(), service.clone());
                        kept_least(&mut self.instances, instance.clone(), named, |new, old| {
                            message::spelling_order(&new.0, &old.0)
                        });
                    }
                }
                Data::Service {
                    priority,
                    weight,
                    port,
                    target,
                } => {
                    let located = Located {
                        priority: *priority,
                        weight: *weight,
                        port: *port,
                        target: target.clone(),
                    };
                    kept_least(&mut self.located, owner, located, Located::order);
                }
                Data::Text(strings) => match text::read(strings) {
                    Ok(text) => {
                        let read = (strings.clone(), text);
                        kept_least(&mut self.texts, owner, read, |new, old| new.0.cmp(&old.0));
                    }
                    Err(_) => {
                        self.refused.insert(owner);
                    }
                },
                Data::Address4(address) => {
                    self.addresses
                        .entry(owner)
                        .or_default()
                        .insert(IpAddr::V4(*address));
                }
                Data::Address6(address) => {
                    self.addresses
                        .entry(owner)
                        .or_default()
                        .insert(IpAddr::V6(*address));
                }
                Data::NameServer(_)
                | Data::CanonicalName(_)
                | Data::StartOfAuthority { .. }
                | Data::TransactionSignature(_)
                | Data::Other { .. } => {}
            }
        }
    }

    /// The instances named, but those refused: what a browse may keep or
    /// ask about, in the order the first [`INSTANCES_KEPT`] are taken in
    /// (SC-14, SC-15). A device is its instances' first label, without
    /// regard to case, and its instances stay together, the one of the
    /// service most preferred -- `services` are in the order of preference,
    /// eSCL over TLS first -- before the others. The devices that offer a
    /// more preferred service come first, so that a flood of instances
    /// under a less preferred one, made up by anyone on the link, crowds
    /// out none of a device that offers the preferred; among the devices
    /// alike, by their label. No two instances are alike in all three: a
    /// label and a service name one instance.
    fn named(&self) -> Vec<(&Name, &(Name, Name))> {
        let rank = |service: &Name| {
            self.services
                .iter()
                .position(|preferred| preferred == service)
                .unwrap_or(self.services.len())
        };
        let device = |name: &Name| {
            name.labels()
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase()
        };
        let mut named: Vec<(&Name, &(Name, Name))> = self
            .instances
            .iter()
            .filter(|(key, _)| !self.refused.contains(*key))
            .collect();
        let mut best: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
        for (name, (_, service)) in &named {
            let offered = best.entry(device(name)).or_insert(usize::MAX);
            *offered = (*offered).min(rank(service));
        }
        let key = |name: &Name, service: &Name| {
            let device = device(name);
            (best.get(&device).copied(), device, rank(service))
        };
        named.sort_by_cached_key(|(name, (_, service))| key(name, service));
        named
    }
}

/// `value` kept for `key` in `map` where none is, or where it comes before
/// the one there in `order`.
fn kept_least<V>(
    map: &mut BTreeMap<Name, V>,
    key: Name,
    value: V,
    order: impl Fn(&V, &V) -> Ordering,
) {
    match map.entry(key) {
        Entry::Vacant(vacant) => {
            vacant.insert(value);
        }
        Entry::Occupied(mut occupied) => {
            if order(&value, occupied.get()) == Ordering::Less {
                occupied.insert(value);
            }
        }
    }
}

/// The complete instances of `services` -- given in the order they are
/// preferred in -- that `messages` describe, at most [`INSTANCES_KEPT`]:
/// by their first label without regard to case, a device's instances under
/// several services together and the preferred service's first, so that a
/// flood under one service crowds out none of another's. An instance a pointer of a service
/// names, its service record's host and port, the host's addresses, and
/// its TXT record's pairs where there is one. An instance without a
/// service record, whose host has no address, or one of whose TXT records
/// is longer than [`text::LONGEST`], is left out. Only responses count,
/// and in them the answers and additional records.
#[must_use]
pub fn instances(messages: &[Message], services: &[Name]) -> Vec<Instance> {
    Said::of(messages, services).instances()
}

/// What a browse of `services` still has to ask, after `messages`: of each
/// of the first [`INSTANCES_KEPT`] instances named, in the order
/// [`instances`] gives them, its service
/// record and its TXT record where none was heard, and of the host of its
/// service record its addresses (A and AAAA) where none was heard -- but
/// of the root, a host that says the service is not there (RFC 2782). In
/// order, each once.
#[must_use]
pub fn missing(messages: &[Message], services: &[Name]) -> Vec<Question> {
    Said::of(messages, services).missing()
}

impl Said {
    /// The complete instances, as [`instances`] says them.
    fn instances(&self) -> Vec<Instance> {
        self.named()
            .into_iter()
            .filter_map(|(key, (name, service))| {
                let located = self.located.get(key)?;
                let addresses = self.addresses.get(&located.target)?;
                Some(Instance {
                    name: name.clone(),
                    instance: message::first_label_text(name),
                    service: service.clone(),
                    host: located.target.clone(),
                    port: located.port,
                    addresses: addresses.iter().copied().collect(),
                    text: self.texts.get(key).map_or_default(|(_, text)| text.clone()),
                })
            })
            .take(INSTANCES_KEPT)
            .collect()
    }

    /// What is still to ask, as [`missing`] says it.
    fn missing(&self) -> Vec<Question> {
        let mut questions = BTreeSet::new();
        for (key, (name, _)) in self.named().into_iter().take(INSTANCES_KEPT) {
            match self.located.get(key) {
                None => {
                    questions.insert(question(name, TYPE_SRV));
                }
                Some(located) => {
                    let host = &located.target;
                    if host.labels().next().is_some() && !self.addresses.contains_key(host) {
                        questions.insert(question(host, TYPE_A));
                        questions.insert(question(host, TYPE_AAAA));
                    }
                }
            }
            if !self.texts.contains_key(key) {
                questions.insert(question(name, TYPE_TXT));
            }
        }
        questions.into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Instant;

    use atomos_dns::message::{
        CLASS_IN, Data, Flag, Flags, Message, Question, Record, TYPE_A, TYPE_AAAA, TYPE_SRV,
        TYPE_TXT,
    };
    use atomos_dns::name::Name;
    use proptest::prelude::*;

    use super::{
        ANSWERS_KEPT, Asked, Asking, Browse, Cards, Destination, Found, HEADER, INSTANCES_KEPT,
        Joined, LONGEST_DATAGRAM, LONGEST_QUERY, Listed, MULTICAST, MULTICAST_V6, PACE, PORT, Pace,
        Pending, QUERIES_A_SECOND, QUIET, Sockets, Unasked, WINDOW, batches, bound, ended,
        identifier, instances, missing, on_link, out_of, question, received, relisted, sent_on,
        timespec, waited_out,
    };

    /// `text` as a name, which it is.
    fn name(text: &str) -> Name {
        text.parse().expect("a name")
    }

    /// The service of the tests.
    fn uscan() -> Name {
        name("_uscan._tcp.local")
    }

    /// The instance `label` of [`uscan`].
    fn instance(label: &str) -> Name {
        Name::below(label.as_bytes(), &uscan()).expect("an instance")
    }

    /// A response's flags, authoritative as every mDNS response is (RFC
    /// 6762 section 18.4).
    fn responding() -> Flags {
        Flags::default()
            .with(Flag::Response, true)
            .with(Flag::Authoritative, true)
    }

    /// A record of `owner` saying `data`, kept two minutes.
    fn record(owner: &Name, data: Data) -> Record {
        Record {
            name: owner.clone(),
            class: CLASS_IN,
            ttl: 120,
            data,
        }
    }

    /// A response whose answers are `records`.
    fn response(records: Vec<Record>) -> Message {
        Message {
            flags: responding(),
            answers: records,
            ..Message::default()
        }
    }

    /// The records of a complete instance `label` of [`uscan`] on `host`,
    /// port 80, at 192.0.2.`last`, its TXT record `rs=eSCL`.
    fn complete(label: &str, host: &str, last: u8) -> Vec<Record> {
        complete_of(&uscan(), label, host, last)
    }

    /// The records of a complete instance `label` of `service`, as
    /// [`complete`] writes them.
    fn complete_of(service: &Name, label: &str, host: &str, last: u8) -> Vec<Record> {
        let named = Name::below(label.as_bytes(), service).expect("an instance");
        vec![
            record(service, Data::Pointer(named.clone())),
            record(
                &named,
                Data::Service {
                    priority: 0,
                    weight: 0,
                    port: 80,
                    target: name(host),
                },
            ),
            record(&named, Data::Text(vec![b"rs=eSCL".to_vec()])),
            record(&name(host), Data::Address4(Ipv4Addr::new(192, 0, 2, last))),
        ]
    }

    mod gathering {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        use super::{
            Data, INSTANCES_KEPT, Message, Record, complete, complete_of, instance, instances,
            name, record, responding, response, uscan,
        };

        #[test]
        fn a_complete_instance_is_found_with_its_host_port_addresses_and_text() {
            let mut records = complete("Canon LiDE 400", "canon.local", 7);
            records.push(record(
                &name("CANON.local"),
                Data::Address6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7)),
            ));
            records.push(record(
                &name("canon.local"),
                Data::Address4(Ipv4Addr::new(192, 0, 2, 7)),
            ));
            records.push(record(
                &name("canon.local"),
                Data::Address4(Ipv4Addr::new(192, 0, 2, 3)),
            ));
            let found = instances(&[response(records)], &[uscan()]);
            assert_eq!(found.len(), 1);
            let canon = &found[0];
            assert_eq!(canon.name, instance("Canon LiDE 400"));
            assert_eq!(canon.instance, "Canon LiDE 400");
            assert_eq!(canon.service, uscan());
            assert_eq!(canon.host, name("canon.local"));
            assert_eq!(canon.port, 80);
            assert_eq!(
                canon.addresses,
                [
                    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3)),
                    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)),
                    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7)),
                ],
                "sorted, each once, IPv4 first"
            );
            assert_eq!(canon.text.value_text("rs").as_deref(), Some("eSCL"));
        }

        #[test]
        fn the_records_of_one_instance_are_gathered_from_every_message() {
            let records = complete("Scanner", "scanner.local", 9);
            let messages: Vec<Message> = records
                .into_iter()
                .map(|record| Message {
                    flags: responding(),
                    additionals: vec![record],
                    ..Message::default()
                })
                .collect();
            assert_eq!(instances(&messages, &[uscan()]).len(), 1);
        }

        #[test]
        fn an_instance_without_a_service_record_or_an_address_is_left_out() {
            let mut without_service = complete("A", "a.local", 1);
            without_service.remove(1);
            let mut without_address = complete("B", "b.local", 2);
            without_address.remove(3);
            let mut without_text = complete("C", "c.local", 3);
            without_text.remove(2);
            let found = instances(
                &[response(
                    [without_service, without_address, without_text].concat(),
                )],
                &[uscan()],
            );
            assert_eq!(found.len(), 1, "{found:?}");
            assert_eq!(found[0].instance, "C");
            assert!(found[0].text.is_empty(), "no TXT record, no pairs");
        }

        #[test]
        fn an_instance_with_an_oversized_text_record_is_refused() {
            let mut records = complete("Big", "big.local", 1);
            records.push(record(
                &instance("Big"),
                Data::Text(vec![vec![b'x'; 255]; 6]),
            ));
            assert_eq!(instances(&[response(records)], &[uscan()]), []);
        }

        #[test]
        fn what_is_no_answer_to_the_browse_is_passed_over() {
            let wanted = complete("Kept", "kept.local", 1);
            // Gone: every record of its instance said with a TTL of zero.
            let gone: Vec<_> = complete("Gone", "gone.local", 2)
                .into_iter()
                .map(|record| Record { ttl: 0, ..record })
                .collect();
            // Of another class.
            let chaos: Vec<_> = complete("Chaos", "chaos.local", 3)
                .into_iter()
                .map(|record| Record { class: 3, ..record })
                .collect();
            // A pointer of a service not asked about, and one to a name not
            // directly below the service.
            let printer = name("_ipp._tcp.local");
            let mut stray = complete("Stray", "stray.local", 4);
            stray[0] = record(&printer, Data::Pointer(name("Stray._ipp._tcp.local")));
            let mut deep = complete("Deep", "deep.local", 5);
            deep[0] = record(&uscan(), Data::Pointer(name("x.Deep._uscan._tcp.local")));
            // A query's records, in its answers, and a response's
            // authority section.
            let query = Message {
                answers: complete("Asked", "asked.local", 6),
                ..Message::default()
            };
            let authority = Message {
                flags: responding(),
                authorities: complete("Claimed", "claimed.local", 7),
                ..Message::default()
            };
            // A record of a type the browse does not read.
            let other = record(
                &instance("Kept"),
                Data::Other {
                    kind: 47,
                    data: vec![0; 3],
                },
            );
            let messages = [
                response([wanted, gone, chaos, stray, deep, vec![other]].concat()),
                query,
                authority,
            ];
            let found = instances(&messages, &[uscan()]);
            assert_eq!(
                found
                    .iter()
                    .map(|found| found.instance.as_str())
                    .collect::<Vec<_>>(),
                ["Kept"]
            );
        }

        #[test]
        fn of_several_service_records_the_lowest_priority_and_greatest_weight_is_taken() {
            let named = instance("Twice");
            let service = |priority, weight, port, host: &str| {
                record(
                    &named,
                    Data::Service {
                        priority,
                        weight,
                        port,
                        target: name(host),
                    },
                )
            };
            let mut records = complete("Twice", "first.local", 1);
            records.push(service(0, 5, 81, "second.local"));
            records.push(service(1, 9, 82, "third.local"));
            records.push(service(0, 5, 83, "fourth.local"));
            records.push(service(0, 5, 81, "Second.local"));
            records.push(record(
                &name("second.local"),
                Data::Address4(Ipv4Addr::new(192, 0, 2, 2)),
            ));
            let found = instances(&[response(records)], &[uscan()]);
            assert_eq!(found[0].port, 81);
            assert_eq!(
                found[0].host.to_string(),
                "Second.local",
                "of two spellings, the first in byte order"
            );
        }

        #[test]
        fn of_several_text_records_and_spellings_the_least_is_taken() {
            let mut records = complete("Spelled", "spelled.local", 1);
            records.push(record(&uscan(), Data::Pointer(instance("SPELLED"))));
            records.push(record(
                &instance("spelled"),
                Data::Text(vec![b"rs=aaa".to_vec()]),
            ));
            let found = instances(&[response(records)], &[uscan()]);
            assert_eq!(found.len(), 1);
            assert_eq!(found[0].instance, "SPELLED");
            assert_eq!(found[0].text.value_text("rs").as_deref(), Some("aaa"));
        }

        #[test]
        fn no_more_instances_are_kept_than_the_bound_the_first_by_name() {
            let records: Vec<_> = (0..INSTANCES_KEPT + 6)
                .rev()
                .flat_map(|index| {
                    complete(
                        &format!("Scanner {index:03}"),
                        &format!("host-{index}.local"),
                        u8::try_from(index).expect("few"),
                    )
                })
                .collect();
            let found = instances(&[response(records)], &[uscan()]);
            assert_eq!(found.len(), INSTANCES_KEPT);
            assert_eq!(found[0].instance, "Scanner 000");
            assert_eq!(found[INSTANCES_KEPT - 1].instance, "Scanner 063");
        }

        #[test]
        fn a_flood_of_plain_instances_crowds_out_no_device_that_offers_tls() {
            // SC-14 and SC-15, and the coordinator's decision of 2026-12-22
            // recorded in decision 0271: three printers offer eSCL over TLS
            // and plain; anyone on the link names 64 plain instances more,
            // their labels sorting before the printers'. Seventy in all,
            // sixty-four kept. Oracle: the order the decision states.
            let secure = name("_uscans._tcp.local");
            let services = [secure.clone(), uscan()];
            let mut records = Vec::new();
            for (index, device) in ["Canon", "Epson", "HP"].into_iter().enumerate() {
                let last = u8::try_from(index).expect("few");
                for service in [&uscan(), &secure] {
                    records.extend(complete_of(
                        service,
                        device,
                        &format!("{device}.local"),
                        last,
                    ));
                }
            }
            for index in 0..INSTANCES_KEPT {
                let last = 100 + u8::try_from(index).expect("few");
                records.extend(complete(&format!("Aaa {index:03}"), "flood.local", last));
            }
            let found = instances(&[response(records)], &services);
            assert_eq!(found.len(), INSTANCES_KEPT);
            let kept: Vec<(String, bool)> = found
                .iter()
                .map(|kept| (kept.instance.clone(), kept.service == secure))
                .collect();
            let mut expected: Vec<(String, bool)> = ["Canon", "Epson", "HP"]
                .into_iter()
                .flat_map(|device| [(device.to_owned(), true), (device.to_owned(), false)])
                .collect();
            expected
                .extend((0..INSTANCES_KEPT - 6).map(|index| (format!("Aaa {index:03}"), false)));
            assert_eq!(
                kept, expected,
                "every device that offers TLS first, its two instances together, TLS's first"
            );
        }

        #[test]
        fn a_device_s_instances_stay_together_whatever_the_case_of_their_labels() {
            // Devices alike in what they offer sort by their label without
            // regard to case, a device's instances side by side.
            let secure = name("_uscans._tcp.local");
            let mut records = complete("beta", "beta.local", 1);
            records.extend(complete_of(&secure, "BETA", "beta.local", 1));
            records.extend(complete("Alpha", "alpha.local", 2));
            records.extend(complete_of(&secure, "alpha", "alpha.local", 2));
            records.extend(complete("gamma", "gamma.local", 3));
            records.extend(complete("Delta", "delta.local", 4));
            let found = instances(&[response(records)], &[secure.clone(), uscan()]);
            let kept: Vec<(&str, bool)> = found
                .iter()
                .map(|kept| (kept.instance.as_str(), kept.service == secure))
                .collect();
            assert_eq!(
                kept,
                [
                    ("alpha", true),
                    ("Alpha", false),
                    ("BETA", true),
                    ("beta", false),
                    ("Delta", false),
                    ("gamma", false)
                ]
            );
        }
    }

    mod asking {
        use super::{
            Data, INSTANCES_KEPT, Name, Question, TYPE_A, TYPE_AAAA, TYPE_SRV, TYPE_TXT, complete,
            instance, missing, name, question, record, response, uscan,
        };

        #[test]
        fn an_instance_named_alone_is_asked_for_its_service_and_text() {
            let pointed = vec![record(&uscan(), Data::Pointer(instance("Canon")))];
            assert_eq!(
                missing(&[response(pointed)], &[uscan()]),
                [
                    question(&instance("Canon"), TYPE_TXT),
                    question(&instance("Canon"), TYPE_SRV),
                ]
            );
        }

        #[test]
        fn a_host_without_an_address_is_asked_for_both_kinds_once() {
            let mut first = complete("One", "shared.local", 1);
            first.truncate(3);
            let mut second = complete("Two", "SHARED.local", 1);
            second.truncate(3);
            assert_eq!(
                missing(&[response([first, second].concat())], &[uscan()]),
                [
                    question(&name("shared.local"), TYPE_A),
                    question(&name("shared.local"), TYPE_AAAA),
                ]
            );
        }

        #[test]
        fn nothing_is_asked_of_a_complete_refused_or_absent_instance() {
            let complete_one = complete("Done", "done.local", 1);
            let mut refused = vec![record(&uscan(), Data::Pointer(instance("Big")))];
            refused.push(record(
                &instance("Big"),
                Data::Text(vec![vec![b'x'; 255]; 6]),
            ));
            let mut absent = complete("Absent", "absent.local", 2);
            absent[1] = record(
                &instance("Absent"),
                Data::Service {
                    priority: 0,
                    weight: 0,
                    port: 0,
                    target: name("."),
                },
            );
            assert_eq!(
                missing(
                    &[response([complete_one, refused, absent].concat())],
                    &[uscan()]
                ),
                Vec::<Question>::new()
            );
        }

        #[test]
        fn only_the_first_instances_by_name_are_asked_about() {
            let pointers: Vec<_> = (0..=INSTANCES_KEPT)
                .map(|index| record(&uscan(), Data::Pointer(instance(&format!("S {index:03}")))))
                .collect();
            let asked = missing(&[response(pointers)], &[uscan()]);
            assert_eq!(asked.len(), 2 * INSTANCES_KEPT);
            let last: Name = instance(&format!("S {:03}", INSTANCES_KEPT - 1));
            assert!(asked.iter().any(|question| question.name == last));
            let beyond = instance(&format!("S {INSTANCES_KEPT:03}"));
            assert!(!asked.iter().any(|question| question.name == beyond));
        }
    }

    mod running {
        use std::collections::BTreeSet;
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

        use atomos_syscall::net::AddressFamily;
        use atomos_syscall_process::Errno;

        use super::{
            ANSWERS_KEPT, Asked, Asking, Browse, Cards, Destination, LONGEST_DATAGRAM, Listed,
            MULTICAST, MULTICAST_V6, Message, PORT, Sockets, Unasked, WINDOW, bound, identifier,
            on_link, received, relisted, responding, sent_on, timespec, uscan, waited_out,
        };

        /// The groups of the browse of every card.
        const GROUPS: Asked = Asked::Groups {
            interfaces: None,
            port: PORT,
        };

        #[test]
        fn a_browse_asks_the_mdns_groups_unless_told_otherwise() {
            assert_eq!(MULTICAST.to_string(), "224.0.0.251:5353");
            assert_eq!(MULTICAST_V6.to_string(), "[ff02::fb]:5353");
            let browse = Browse::new(vec![uscan()], WINDOW);
            assert_eq!(browse.asked, GROUPS);
            assert_eq!(browse.window, WINDOW);
            let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, 4711));
            let alone = browse.clone().to(loopback);
            assert_eq!(alone.asked, Asked::Alone(loopback));
            // A group's own address is the browse of the groups again.
            assert_eq!(alone.clone().to(MULTICAST).asked, GROUPS);
            assert_eq!(alone.to(MULTICAST_V6).asked, GROUPS);
            assert_eq!(
                browse.on(vec![1], 4711).asked,
                Asked::Groups {
                    interfaces: Some(vec![1]),
                    port: 4711
                }
            );
        }

        #[test]
        fn each_query_goes_to_both_groups_out_of_every_card_asked_on() {
            let browse = Browse::new(vec![uscan()], WINDOW);
            let out = |address: SocketAddr, interface| Destination {
                address,
                interface: Some(interface),
            };
            assert_eq!(
                browse.destinations(&[2, 3]),
                [
                    out(MULTICAST, 2),
                    out(MULTICAST_V6, 2),
                    out(MULTICAST, 3),
                    out(MULTICAST_V6, 3),
                ]
            );
            // Cards named are asked on alone, at the port named: what a list
            // says is never asked.
            let chosen = browse.clone().on(vec![1], 4711);
            assert_eq!(
                chosen.destinations(&[2, 3]),
                [
                    out(SocketAddr::from((Ipv4Addr::new(224, 0, 0, 251), 4711)), 1),
                    out(
                        SocketAddr::from((Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb), 4711)),
                        1
                    ),
                ]
            );
            assert_eq!(browse.clone().on(Vec::new(), 4711).destinations(&[2]), []);
            let loopback = SocketAddr::from((Ipv6Addr::LOCALHOST, 4711));
            assert_eq!(
                browse.to(loopback).destinations(&[2]),
                [Destination {
                    address: loopback,
                    interface: None
                }]
            );
        }

        /// Verifies: REQ-NETLINK-9. Technique: partition. Oracle:
        /// specification. A listing while a browse runs is taken as it is
        /// said; one the kernel changed during every dump leaves the cards
        /// as they were -- none new, one coming up still so -- its
        /// announcements listing them again at the next wait; one the
        /// kernel could not be asked for ends the browse.
        #[test]
        fn a_listing_while_a_browse_runs_is_taken_passed_over_in_a_storm_or_its_end() {
            let listed = Listed {
                ready: vec![2],
                coming: true,
            };
            assert_eq!(relisted(Ok(listed.clone()), false).expect("taken"), listed);
            for coming in [false, true] {
                let storm = std::io::Error::from(atomos_netlink::Interrupted);
                assert_eq!(
                    relisted(Err(storm), coming).expect("passed over"),
                    Listed {
                        ready: Vec::new(),
                        coming
                    },
                    "no card new, and coming as it was"
                );
            }
            let refused = std::io::Error::from_raw_os_error(Errno::NOBUFS.raw_os_error());
            let ended =
                relisted(Err(refused), false).expect_err("a listing refused ends the browse");
            assert!(matches!(ended, Unasked::Unlisted { .. }), "{ended:?}");
            assert_eq!(ended.to_string(), "the network cards could not be listed");
            let source = std::error::Error::source(&ended).expect("what the kernel said");
            assert_eq!(
                source.to_string(),
                std::io::Error::from_raw_os_error(Errno::NOBUFS.raw_os_error()).to_string()
            );
        }

        /// Verifies: REQ-NETLINK-9. Technique: scenario. Oracle: observation.
        /// The cards a browse asks on are those `sysfs` -- another reader
        /// than the browse's -- says carry multicast and can send: each
        /// asked on is up, its carrier on, its `operstate` up or unknown,
        /// never the loopback; and each up, carrying multicast, its carrier
        /// on and its `operstate` up is asked on. Whether a card unknown
        /// sends is its kind's to say, which `sysfs` does not. A card gone,
        /// or listed otherwise before and after `sysfs` was read, is passed
        /// over: the machine's network is shared with whatever else runs on
        /// it.
        #[test]
        fn the_cards_asked_on_are_those_that_carry_multicast_and_transmit_as_sysfs_says() {
            let listing = || {
                Cards::watched()
                    .and_then(|mut cards| cards.listed())
                    .expect("listed")
                    .ready
            };
            let before = listing();
            let read = |card: &std::path::Path, file: &str| {
                std::fs::read_to_string(card.join(file)).map(|text| text.trim().to_owned())
            };
            // A card as `sysfs` says it: its index, flags, carrier and state;
            // the carrier of a card down reads as `EINVAL`, said as none.
            let said = |card: &std::path::Path| -> std::io::Result<(u32, u32, String, String)> {
                let index = read(card, "ifindex")?
                    .parse()
                    .map_err(std::io::Error::other)?;
                let flags = u32::from_str_radix(read(card, "flags")?.trim_start_matches("0x"), 16)
                    .map_err(std::io::Error::other)?;
                let carrier = read(card, "carrier").unwrap_or_default();
                Ok((index, flags, carrier, read(card, "operstate")?))
            };
            let cards: Vec<_> = std::fs::read_dir("/sys/class/net")
                .expect("the cards in sysfs")
                .filter_map(|entry| {
                    let card = entry.expect("a card").path();
                    said(&card).ok().map(|said| (card, said))
                })
                .collect();
            let after = listing();
            // IFF_UP, IFF_LOOPBACK and IFF_MULTICAST (`if.h`).
            let (up, loopback, multicast) = (0x1, 0x8, 0x1000);
            for (card, (index, flags, carrier, state)) in &cards {
                let sends = flags & (up | loopback | multicast) == up | multicast && carrier == "1";
                match (before.contains(index), after.contains(index)) {
                    (true, true) => {
                        assert!(sends, "{card:?}: {flags:#x}, carrier {carrier}");
                        assert!(state == "up" || state == "unknown", "{card:?}: {state}");
                    }
                    (false, false) => {
                        assert!(
                            !(sends && state == "up"),
                            "{card:?} transmits, not asked on"
                        );
                    }
                    // Changed while it was read: passed over.
                    _ => {}
                }
            }
            assert!(!before.contains(&1), "the loopback is never asked on");
            assert!(
                cards.iter().any(|(_, (index, ..))| *index == 1),
                "sysfs says the cards"
            );
        }

        /// Verifies: REQ-NETLINK-9. Technique: boundary. Oracle:
        /// specification. A browse no card transmits for yet has nothing
        /// pending: nothing is sent, and no identifier drawn.
        #[test]
        fn a_browse_with_nothing_pending_sends_nothing() {
            let sockets = Sockets {
                four: bound(AddressFamily::INET).expect("a socket"),
                six: Err(Errno::ACCESS),
            };
            let mut asking = Asking::new(&[uscan()], &[]);
            let mut outgoing = None;
            assert_eq!(
                sent_on(&sockets, &mut asking, &mut outgoing).expect("nothing to send"),
                0
            );
            assert!(outgoing.is_none() && asking.sent.is_empty());
        }

        #[test]
        fn a_family_without_a_socket_is_sent_nothing_and_says_why() {
            let sockets = Sockets {
                four: bound(AddressFamily::INET).expect("a socket"),
                six: Err(Errno::ACCESS),
            };
            let six = Destination {
                address: SocketAddr::from((Ipv6Addr::LOCALHOST, PORT)),
                interface: None,
            };
            let error = sockets.sent(b"asked", six).expect_err("no socket");
            assert_eq!(error.raw_os_error(), Some(Errno::ACCESS.raw_os_error()));
            // Nothing came, and the wait ends at once: no socket is ready.
            assert_eq!(sockets.listening().len(), 1, "IPv4's alone");
            sockets
                .waited(std::time::Instant::now(), None)
                .expect("waited for nothing");
            let mut datagram = [0; 16];
            assert!(
                received(&sockets.four, &mut datagram)
                    .expect("nothing waits")
                    .is_none(),
                "nothing came, said at once"
            );
        }

        #[test]
        fn a_wait_a_signal_interrupts_is_made_again_with_what_is_left() {
            let until = std::time::Instant::now() + WINDOW;
            let mut given = Vec::new();
            let answered = waited_out(until, |left| {
                given.push(left);
                if given.len() == 1 {
                    Err(Errno::INTR)
                } else {
                    Ok(given.len())
                }
            });
            assert_eq!(answered, Ok(2));
            assert!(given[1] <= given[0] && given[0] <= WINDOW, "{given:?}");
            let refused = waited_out(until, |_| Err::<(), _>(Errno::INVAL));
            assert_eq!(refused, Err(Errno::INVAL));
        }

        #[test]
        fn a_length_is_given_to_poll_whole_and_one_beyond_it_as_long_as_it_holds() {
            let window = timespec(WINDOW);
            assert_eq!((window.tv_sec, window.tv_nsec), (1, 500_000_000));
            assert_eq!(timespec(std::time::Duration::MAX).tv_sec, i64::MAX);
        }

        #[test]
        fn an_answer_is_taken_from_a_responder_on_the_link_alone_and_within_the_bounds() {
            let browse = Browse::new(vec![uscan()], WINDOW);
            let services = [uscan()];
            let mut asking = Asking::new(&services, &[]);
            asking.sent.insert(7);
            let answer = Message {
                id: 7,
                flags: responding(),
                ..Message::default()
            }
            .bytes()
            .expect("written");
            let responder = SocketAddr::from((Ipv4Addr::new(192, 168, 1, 40), PORT));
            let elsewhere = SocketAddr::from((Ipv4Addr::new(192, 168, 1, 40), 5354));
            let afar = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), PORT));
            assert!(browse.answer(&answer, responder, &asking).is_some());
            assert!(browse.answer(&answer, elsewhere, &asking).is_none());
            assert!(
                browse.answer(&answer, afar, &asking).is_none(),
                "a responder beyond the link"
            );
            assert!(browse.answer(b"\x00\x07", responder, &asking).is_none());
            let query = Message {
                id: 7,
                ..Message::default()
            }
            .bytes()
            .expect("written");
            assert!(browse.answer(&query, responder, &asking).is_none());
            let mut long = answer.clone();
            long.resize(LONGEST_DATAGRAM + 1, 0);
            assert!(browse.answer(&long, responder, &asking).is_none());
            // Told a destination, the browse takes that address's answers
            // alone, from whatever port it has.
            let told = browse.clone().to(elsewhere);
            assert!(told.answer(&answer, elsewhere, &asking).is_some());
            assert!(told.answer(&answer, responder, &asking).is_none());
            // Told the groups' port, the browse takes answers from there.
            let tested = browse.clone().on(vec![1], 5354);
            assert!(tested.answer(&answer, elsewhere, &asking).is_some());
            assert!(tested.answer(&answer, responder, &asking).is_none());
            // An answer to no query sent, and one beyond the answers kept.
            asking.sent = BTreeSet::from([8]);
            assert!(browse.answer(&answer, responder, &asking).is_none());
            asking.sent.insert(7);
            asking.kept = ANSWERS_KEPT;
            assert!(browse.answer(&answer, responder, &asking).is_none());
        }

        #[test]
        fn the_local_network_is_the_private_shared_link_local_and_loopback_ranges() {
            for (address, local) in [
                ("10.1.2.3", true),
                ("172.16.0.1", true),
                ("172.32.0.1", false),
                ("192.168.178.20", true),
                ("100.64.0.1", true),
                ("100.127.255.254", true),
                ("100.128.0.1", false),
                ("100.63.255.255", false),
                ("169.254.10.20", true),
                ("127.0.0.1", true),
                ("192.0.2.1", false),
                ("8.8.8.8", false),
                ("::1", true),
                ("fd12:3456::1", true),
                ("fc00::1", true),
                ("fe80::1", true),
                ("febf::1", true),
                ("fec0::1", false),
                ("2001:db8::1", false),
                ("::ffff:192.168.1.1", false),
            ] {
                let parsed: IpAddr = address.parse().expect("an address");
                assert_eq!(on_link(parsed), local, "{address}");
            }
            assert!(on_link(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        }

        #[test]
        fn an_identifier_is_drawn_again_while_it_is_zero_or_already_sent() {
            let mut left = [[0x12, 0x34], [0, 7], [0, 0]].to_vec();
            let id = identifier(&BTreeSet::from([7]), || {
                Ok(left.pop().expect("a draw left"))
            });
            assert_eq!(id.ok(), Some(0x1234));
            assert!(left.is_empty(), "three drawn: {left:?}");
        }
    }

    mod waiting {
        use std::time::Instant;

        use atomos_dns::message::{TYPE_PTR, TYPE_SRV, TYPE_TXT};
        use atomos_netlink::OperationalState;
        use atomos_netlink::route::{KernelKind, KernelLink};

        use super::{
            Asking, Data, Found, Joined, Pending, QUIET, Unasked, complete, ended, instance,
            out_of, question, record, response, uscan,
        };

        /// A wire's end of `index` that carries multicast, up and its
        /// carrier on, in `state`.
        fn card(index: u32, state: OperationalState) -> KernelLink {
            KernelLink {
                index,
                name: format!("card{index}"),
                kind: KernelKind::Veth,
                master: None,
                parent: None,
                up: true,
                carrier: true,
                state,
                multicast: true,
                promote_secondaries: None,
                port: None,
                permanent: None,
            }
        }

        /// Verifies: REQ-NETLINK-9. Technique: scenario. Oracle:
        /// specification. The order forced: a listing read between the
        /// link watch writing a card's state and giving its queue says the
        /// card transmits, and it is asked; the announcement the kernel
        /// sends once the queue is given says so again, and the card is
        /// asked once more -- once: a later announcement asks nothing, nor
        /// one of a card never asked, nor a first one that says the card
        /// does not transmit (whose next listing asks it as any card).
        #[test]
        fn a_card_listed_before_its_queue_was_given_is_asked_once_more_at_its_announcement() {
            let mut joined = Joined::default();
            assert_eq!(joined.listed(&[3]), [3], "the listing in between asks it");
            assert_eq!(joined.listed(&[3]), Vec::<u32>::new(), "asked on already");
            let up = card(3, OperationalState::Up);
            assert_eq!(
                joined.announced(std::slice::from_ref(&up)),
                [3],
                "asked once more"
            );
            assert_eq!(
                joined.announced(&[up]),
                Vec::<u32>::new(),
                "once, not again"
            );
            assert_eq!(joined.listed(&[3, 4]), [4]);
            assert_eq!(
                joined.announced(&[
                    card(4, OperationalState::Unknown),
                    card(5, OperationalState::Up)
                ]),
                Vec::<u32>::new(),
                "card 4 announced as not yet transmitting, card 5 never asked"
            );
            assert_eq!(
                joined.announced(&[card(4, OperationalState::Up)]),
                Vec::<u32>::new()
            );
            let mut quiet = card(6, OperationalState::Up);
            quiet.multicast = false;
            joined.listed(&[6]);
            assert_eq!(
                joined.announced(&[quiet]),
                Vec::<u32>::new(),
                "no multicast"
            );
            // Asked once more: every question so far, out of that card,
            // where it was asked before; a reach of none there ends
            // nothing.
            let services = [uscan()];
            let mut asking = Asking::new(&services, &out_of(3, 5353));
            asking.pending.clear();
            asking.again(&out_of(3, 5353));
            assert_eq!(
                asking.pending.iter().collect::<Vec<_>>(),
                [&Pending {
                    questions: vec![question(&uscan(), atomos_dns::message::TYPE_PTR)],
                    to: out_of(3, 5353),
                    everywhere: false,
                }]
            );
            assert_eq!(asking.destinations, out_of(3, 5353), "no card added");
        }

        /// Verifies: REQ-NETLINK-9. Technique: decision-table. Oracle:
        /// specification. A browse ends with what it found where it asked
        /// anywhere; where it asked nowhere, the network is not ready yet
        /// while a card is coming up, and there is none otherwise.
        #[test]
        fn a_browse_asked_nowhere_says_whether_its_network_is_coming() {
            let found = || Found {
                instances: Vec::new(),
                passed_over: 1,
                unsent: 2,
            };
            for coming in [false, true] {
                assert_eq!(ended(found(), true, coming).expect("asked").passed_over, 1);
            }
            let unready = ended(found(), false, true).expect_err("not ready");
            assert!(matches!(unready, Unasked::Unready), "{unready:?}");
            assert_eq!(
                unready.to_string(),
                "the network is not ready yet: a card is still coming up"
            );
            let none = ended(found(), false, false).expect_err("no network");
            assert!(matches!(none, Unasked::Unreachable), "{none:?}");
            assert_eq!(
                none.to_string(),
                "no network: no card carries multicast to one"
            );
        }

        #[test]
        fn a_browse_is_quiet_only_after_an_answer_with_nothing_left_to_ask() {
            let services = [uscan()];
            let mut asking = Asking::new(&services, &out_of(2, 5353));
            assert_eq!(asking.pending.len(), 1, "the first question");
            assert_eq!(asking.quiet_from(false), None, "nothing heard yet");
            asking.pending.clear();
            assert_eq!(asking.quiet_from(false), None, "still nothing heard");
            let at = Instant::now();
            let named = response(vec![record(&uscan(), Data::Pointer(instance("Canon")))]);
            asking.heard(&named, at);
            assert_eq!(
                asking.pending.front().cloned(),
                Some(Pending {
                    questions: vec![
                        question(&instance("Canon"), TYPE_TXT),
                        question(&instance("Canon"), TYPE_SRV),
                    ],
                    to: out_of(2, 5353),
                    everywhere: true,
                })
            );
            asking.heard(&named, at);
            assert_eq!(asking.pending.len(), 1, "each question once");
            asking.pending.clear();
            assert_eq!(asking.quiet_from(false), None, "a question open");
            let later = at + QUIET / 2;
            asking.heard(&response(complete("Canon", "canon.local", 7)), later);
            assert_eq!(asking.kept, 3);
            assert_eq!(asking.quiet_from(false), Some(later + QUIET));
            assert_eq!(asking.quiet_from(true), None, "a card coming up");
        }

        /// Verifies: REQ-NETLINK-9. Technique: scenario. Oracle: specification.
        /// A browse no card transmits for yet asks nothing; the first card
        /// that comes to is asked the services' questions, as everywhere the
        /// browse asks; a card after it is asked every question asked so
        /// far, the follow-ups among them, as one of several -- and the
        /// follow-ups of answers after it go out of both.
        #[test]
        fn a_card_that_comes_to_transmit_is_asked_every_question_asked_so_far() {
            let services = [uscan()];
            let mut asking = Asking::new(&services, &[]);
            assert!(asking.pending.is_empty(), "no card to ask on");
            asking.joined(&[]);
            assert!(asking.pending.is_empty(), "nothing joined");
            asking.joined(&out_of(2, 5353));
            let first = Pending {
                questions: vec![question(&uscan(), TYPE_PTR)],
                to: out_of(2, 5353),
                everywhere: true,
            };
            assert_eq!(asking.pending.iter().collect::<Vec<_>>(), [&first]);
            asking.pending.clear();
            let named = response(vec![record(&uscan(), Data::Pointer(instance("Canon")))]);
            asking.heard(&named, Instant::now());
            asking.pending.clear();
            asking.joined(&out_of(3, 5353));
            let mut questions = vec![
                question(&uscan(), TYPE_PTR),
                question(&instance("Canon"), TYPE_TXT),
                question(&instance("Canon"), TYPE_SRV),
            ];
            questions.sort();
            assert_eq!(
                asking.pending.iter().collect::<Vec<_>>(),
                [&Pending {
                    questions,
                    to: out_of(3, 5353),
                    everywhere: false,
                }]
            );
            asking.pending.clear();
            let canon = response(vec![record(
                &instance("Canon"),
                Data::Service {
                    priority: 0,
                    weight: 0,
                    port: 443,
                    target: "canon.local".parse().expect("a name"),
                },
            )]);
            asking.heard(&canon, Instant::now());
            let everywhere: Vec<_> = out_of(2, 5353).into_iter().chain(out_of(3, 5353)).collect();
            assert!(
                !asking.pending.is_empty()
                    && asking
                        .pending
                        .iter()
                        .all(|query| query.to == everywhere && query.everywhere),
                "{:?}",
                asking.pending
            );
        }
    }

    #[test]
    fn no_more_queries_go_in_a_second_than_the_bound() {
        let start = Instant::now();
        let mut pace = Pace::default();
        for index in 0..QUERIES_A_SECOND {
            let at = start + PACE / 100 * u32::try_from(index).expect("few");
            assert_eq!(pace.claimed(at), None, "query {index}");
        }
        assert_eq!(pace.sent.len(), QUERIES_A_SECOND, "each counted");
        assert_eq!(
            pace.claimed(start + PACE / 2),
            Some(start + PACE),
            "the next a second after the oldest"
        );
        assert_eq!(
            pace.sent.len(),
            QUERIES_A_SECOND,
            "one refused is not counted"
        );
        assert_eq!(
            pace.claimed(start + PACE),
            None,
            "the oldest no longer counts"
        );
        assert_eq!(pace.claimed(start + PACE), Some(start + PACE / 100 + PACE));
    }

    #[test]
    fn questions_are_packed_into_queries_no_longer_than_a_frame_carries() {
        let questions: Vec<Question> = (0..100)
            .map(|index| question(&instance(&format!("Instance {index:03}")), TYPE_SRV))
            .collect();
        let packed = batches(questions.clone());
        assert!(packed.len() > 1);
        assert_eq!(packed.concat(), questions, "in their order");
        let lengths: Vec<usize> = packed
            .iter()
            .map(|batch| crate::message::query(1, batch).expect("written").len())
            .collect();
        assert!(
            lengths.iter().all(|length| *length <= LONGEST_QUERY),
            "{lengths:?}"
        );
        // Each but the last is full: the next question, of 36 bytes, did
        // not fit.
        let question_length = instance("Instance 000")
            .labels()
            .map(<[u8]>::len)
            .sum::<usize>()
            + 4
            + 4
            + 1;
        assert!(
            lengths[..lengths.len() - 1]
                .iter()
                .all(|length| length + question_length > LONGEST_QUERY),
            "{lengths:?}"
        );
        assert_eq!(lengths[0] - HEADER, question_length * packed[0].len());
        assert_eq!(batches(Vec::new()), Vec::<Vec<Question>>::new());
    }

    /// A message of the records of some instances -- complete, or named
    /// alone -- in any of their parts.
    fn any_messages() -> impl Strategy<Value = Vec<Message>> {
        let records = (0u8..6, any::<bool>(), 1u8..4).prop_map(|(index, whole, last)| {
            let mut records =
                complete(&format!("S{index}"), &format!("h{}.local", index % 3), last);
            if !whole {
                records.truncate(1);
            }
            records
        });
        proptest::collection::vec(records, 0..12)
            .prop_flat_map(|groups| {
                let records: Vec<Record> = groups.concat();
                let count = records.len();
                (Just(records), proptest::collection::vec(0..4usize, count))
            })
            .prop_map(|(records, places)| {
                let mut messages = vec![response(Vec::new()); 4];
                for (record, place) in records.into_iter().zip(places) {
                    messages[place].answers.push(record);
                }
                messages
            })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn what_is_found_and_asked_does_not_depend_on_the_order_messages_came_in(
            (messages, shuffled) in any_messages()
                .prop_flat_map(|messages| (Just(messages.clone()), Just(messages).prop_shuffle())),
        ) {
            let found = instances(&messages, &[uscan()]);
            let asked = missing(&messages, &[uscan()]);
            prop_assert_eq!(&instances(&shuffled, &[uscan()]), &found);
            prop_assert_eq!(&missing(&shuffled, &[uscan()]), &asked);
            // And the records of each message in the other order.
            let reversed: Vec<Message> = shuffled
                .into_iter()
                .map(|mut message| {
                    message.answers.reverse();
                    message
                })
                .collect();
            prop_assert_eq!(&instances(&reversed, &[uscan()]), &found);
            prop_assert_eq!(&missing(&reversed, &[uscan()]), &asked);
        }
    }
}
