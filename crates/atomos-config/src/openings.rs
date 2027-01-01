// SPDX-License-Identifier: Apache-2.0

//! What this machine answers on, on each network: every port the ruleset
//! opens, decided once (§11c).
//!
//! The firewall writes its rules from this, each with the ceiling of what it
//! is for; the claims hold the machine to it -- that what answers at its
//! address on a network, asked from that network, is this and nothing else.
//! Two writers of one list would be two lists.

use std::fmt::Write as _;
use std::num::NonZeroU32;

use crate::expectations::Origin;
use crate::schema::Config;
use crate::schema::firewall::{Protocol, Route, parse_port};
use crate::schema::networks::{Internet, Network, Role, Served};
use crate::schema::update::RECEIVE_PORT;

/// What an opening is for.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Of {
    /// The resolver this machine runs, over UDP.
    Resolver,
    /// The same, over TCP, for an answer too long for one packet.
    ResolverOverTcp,
    /// The addresses this machine hands out.
    Dhcp,
    /// The clock this machine keeps.
    Clock,
    /// The keys of its clock, over NTS (Q-263).
    ClockKeys,
    /// SSH.
    Ssh,
    /// The receiver of the versions an administrator pushes (decision
    /// 0098).
    Receiver,
    /// A `WireGuard` access, by the network it makes.
    WireGuard(String),
    /// A link between sites, by its name (Q-274).
    Link(String),
    /// A service of the operator's own, by its name (M3.22).
    Service(String),
    /// The backup's endpoint, for the one address that may log in there:
    /// its hub pulling, or a machine of the hub's fetching its backups back
    /// (Q-454). Accepted from that address alone.
    Backup(String),
    /// The lease updates and heartbeats of a router pair's DHCP servers
    /// (decision 0128), from the partner's address alone: the address.
    Failover(String),
    /// The reflector of multicast DNS and SSDP (roadmap M5.68): what it
    /// hears on a network that takes part in a pair
    /// ([`crate::reflection::networks`]), and the answers to the searches it
    /// sends into an announcing one ([`REFLECTOR_SEARCH_PORT`]).
    Reflector,
    /// What another member of the cluster asks of this one -- its API
    /// server, etcd, the kubelet and the pods' tunnel (decision 0148) --
    /// from that member's address alone: the address.
    Cluster(String),
}

/// One port, on one network, for one reason, and how much of it one source
/// may have: made by this module alone, its limit decided by what it is
/// for, so that no crate writes an opening with a limit of its own.
///
/// ```compile_fail
/// use atomos_config::openings::{Of, Opening, WIREGUARD};
/// use atomos_config::schema::firewall::Protocol;
/// // STD-SEC-53: an SSH opening with a tunnel's limit is no opening.
/// let _ = Opening {
///     from: "uplink".to_owned(),
///     protocol: Protocol::Tcp,
///     port: 22,
///     because: String::new(),
///     of: Of::Ssh,
///     limit: WIREGUARD,
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Opening {
    /// The logical network it may be reached from, which is also the
    /// interface name once the hardware is assigned.
    from: String,
    /// TCP or UDP.
    protocol: Protocol,
    /// The port.
    port: u16,
    /// Why it is open, in a few words, for whoever reads the ruleset on a
    /// running machine.
    because: String,
    /// What it is for.
    of: Of,
    /// How much of it one source may have: part of the opening, so that no
    /// opening exists without one (§12, Q-036; STD-SEC-53) -- decided by
    /// what it is for ([`Limit::of`]), never by a field.
    limit: Limit,
    /// Where the configuration asks for it: what `atomos diff` says it is
    /// opened or closed by. Last, and no part of what the opening is
    /// ([`Opening::opens_as`]): two lines asking for one port open it once.
    origin: Origin,
}

impl Opening {
    /// The logical network it may be reached from.
    #[must_use]
    pub fn network(&self) -> &str {
        &self.from
    }

    /// TCP or UDP.
    #[must_use]
    pub const fn protocol(&self) -> Protocol {
        self.protocol
    }

    /// The port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Why it is open, in a few words.
    #[must_use]
    pub fn because(&self) -> &str {
        &self.because
    }

    /// What it is for.
    #[must_use]
    pub const fn of(&self) -> &Of {
        &self.of
    }

    /// How much of it one source may have.
    #[must_use]
    pub const fn limit(&self) -> &Limit {
        &self.limit
    }

    /// Where the configuration asks for it, said by the file and field it
    /// is written in ([`Origin::attribute`]).
    #[must_use]
    pub const fn origin(&self) -> &Origin {
        &self.origin
    }

    /// Whether it opens what `other` opens: the same port, from the same
    /// network, for the same reason, with the same limit -- wherever each
    /// is asked for.
    fn opens_as(&self, other: &Self) -> bool {
        (
            &self.from,
            self.protocol,
            self.port,
            &self.because,
            &self.of,
            &self.limit,
        ) == (
            &other.from,
            other.protocol,
            other.port,
            &other.because,
            &other.of,
            &other.limit,
        )
    }

    /// Whether a scanner on the opening's network sees it answer, which the
    /// scan of every network (`firewall:answers/<network>`) holds it to: every
    /// opening but
    ///
    /// - one that answers its one peer alone, never a scanner's address --
    ///   a `WireGuard` access or link, which answers no packet without the
    ///   peer's key, the backup's endpoint, a pair's failover and a cluster's
    ///   ports, which answer its other members alone (decision 0148);
    /// - the DHCP of a router pair's standby, which answers no client while
    ///   its partner serves (hot standby, decision 0128);
    /// - a service of the operator's over UDP, which answers in its own
    ///   protocol, one a scanner does not speak;
    /// - a service narrowed to countries, which answers no address outside
    ///   them, the prober's among them (decision 0092): `services:narrowed/`
    ///   asks it refused;
    /// - the reflector's, whose sockets are bound to their groups' addresses,
    ///   224.0.0.251:5353 and 239.255.255.250:1900, and hear nothing sent to
    ///   the machine's own -- asked there, the ports are closed -- and whose
    ///   search port answers nothing it did not ask for first.
    #[must_use]
    pub fn answers_a_scanner(&self, config: &Config) -> bool {
        let one_peer = matches!(
            self.of,
            Of::WireGuard(_) | Of::Link(_) | Of::Backup(_) | Of::Failover(_) | Of::Cluster(_)
        );
        let reflector = self.of == Of::Reflector;
        let standby = self.of == Of::Dhcp && standby(config);
        let own_protocol = matches!(self.of, Of::Service(_)) && self.protocol == Protocol::Udp;
        let narrowed =
            crate::threats::narrowed_on(config, &self.from, self.protocol, self.port).is_some();
        !(one_peer || standby || own_protocol || narrowed || reflector)
    }

    /// `of`, on `protocol`/`port`, reached from `from` because of
    /// `because`, with the limit what it is for has ([`Limit::of`]), asked
    /// for at `origin`: the one way an opening is made.
    fn new(
        (from, protocol, port): (String, Protocol, u16),
        because: String,
        of: Of,
        origin: Origin,
    ) -> Self {
        let limit = Limit::of(&of, protocol);
        Self {
            from,
            protocol,
            port,
            because,
            of,
            limit,
            origin,
        }
    }
}

/// What counts as one source of a limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Source {
    /// Its address. What almost everything is counted by.
    Address,
    /// Its hardware address: for a service a client reaches **before it has
    /// an address**. A DHCP discover comes from `0.0.0.0`, so counting by
    /// address would put every client of the network into one bucket, and
    /// the first machine to misbehave would take the address service away
    /// from the whole network.
    Hardware,
}

/// Whether a limit counts packets, conversations or handshakes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Counting {
    /// Every packet: a service with no connections, where a packet *is* a
    /// request.
    EveryPacket,
    /// The first packet of each new conversation, as the connection tracker
    /// tells it: anything over TCP. It is what a flood looks like, and it
    /// puts no ceiling on a transfer somebody wanted.
    NewConnection,
    /// Each handshake begun, by the first word of what the datagram carries:
    /// a `WireGuard` handshake initiation (message type 1, three reserved
    /// zeros; the protocol's whitepaper, section 5.4.2). A `WireGuard` port
    /// is kept from the connection tracker where the internet reaches it
    /// (`filtering::is_untracked`), so no conversation could be told; the
    /// tunnel's own data, every other message, is never counted.
    HandshakeBegun,
}

impl Source {
    /// The key nftables counts a source by, over IPv4.
    #[must_use]
    pub const fn nft(self) -> &'static str {
        match self {
            Self::Address => "ip saddr",
            Self::Hardware => "ether saddr",
        }
    }
}

impl Counting {
    /// What nftables matches of a packet for it to be counted, after the
    /// port, as `nft list ruleset` prints it back: nothing for every packet,
    /// the tracker's word for a new conversation, the first 32 bits after
    /// the UDP header for a handshake begun.
    #[must_use]
    pub const fn nft(self) -> &'static str {
        match self {
            Self::EveryPacket => "",
            Self::NewConnection => " ct state new",
            Self::HandshakeBegun => " @th,64,32 0x1000000",
        }
    }
}

/// The interval a limit's rate is counted over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Interval {
    /// A second.
    Second,
    /// A minute.
    Minute,
}

impl Interval {
    /// The word nftables and a person say it with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Second => "second",
            Self::Minute => "minute",
        }
    }

    /// Its length in seconds.
    #[must_use]
    pub const fn seconds(self) -> u32 {
        match self {
            Self::Second => 1,
            Self::Minute => 60,
        }
    }
}

/// How much one source may have of an opening, a token bucket per source
/// (§12: "a single client must never be able to trigger a limit for
/// everybody else"): `burst` at once, refilled at `rate` a `per`.
///
/// Neither number can be zero, and there is no "none": a limit is the one
/// thing every opening has (Q-036, "a limit always exists"). The numbers sit
/// high, so that nothing in ordinary use meets them, and each says why in
/// [`Limit::reason`], which the manual's table of limits is generated from
/// ([`table`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Limit {
    /// What counts as one source.
    pub by: Source,
    /// What is counted.
    pub counting: Counting,
    /// How many it refills by over `per`.
    pub rate: NonZeroU32,
    /// The interval `rate` is counted over.
    pub per: Interval,
    /// How many one source may have at once, before the rate holds it.
    pub burst: NonZeroU32,
    /// What is counted, in a few words, for whoever reads the ruleset:
    /// `queries from one client`.
    pub counts: &'static str,
    /// Why this number and not another, in a sentence, for the manual.
    pub reason: &'static str,
}

/// A non-zero count, at compile time: a zero is a defect of this file, and
/// stops its build.
const fn count(number: u32) -> NonZeroU32 {
    match NonZeroU32::new(number) {
        Some(count) => count,
        None => panic!("a limit counts at least one"),
    }
}

impl Limit {
    /// How much one source may have of an opening of `of` on `protocol`:
    /// decided here once, by what the opening is for, for the firewall that
    /// writes it, the claims that hold the machine to it and the manual that
    /// says it.
    #[must_use]
    pub const fn of(of: &Of, protocol: Protocol) -> Self {
        match of {
            Of::Resolver => RESOLVER,
            Of::ResolverOverTcp => RESOLVER_OVER_TCP,
            Of::Dhcp => DHCP,
            Of::Clock => CLOCK,
            Of::ClockKeys => CLOCK_KEYS,
            Of::Ssh => SSH,
            Of::Receiver => RECEIVER,
            Of::Backup(_) => BACKUP,
            Of::Failover(_) => FAILOVER,
            Of::WireGuard(_) | Of::Link(_) => WIREGUARD,
            Of::Service(_) => match protocol {
                Protocol::Tcp => SERVICE_OVER_TCP,
                Protocol::Udp => SERVICE_OVER_UDP,
            },
            Of::Reflector => REFLECTOR,
            Of::Cluster(_) => match protocol {
                Protocol::Tcp => CLUSTER_OVER_TCP,
                Protocol::Udp => CLUSTER_OVER_UDP,
            },
        }
    }

    /// The ceiling as nftables' `limit rate over` says it:
    /// `200/second burst 100 packets`.
    #[must_use]
    pub fn nft(&self) -> String {
        format!(
            "{}/{} burst {} packets",
            self.rate,
            self.per.word(),
            self.burst
        )
    }

    /// The ceiling as a person says it: `200 a second, 100 at once`.
    #[must_use]
    pub fn said(&self) -> String {
        format!(
            "{} a {}, {} at once",
            self.rate,
            self.per.word(),
            self.burst
        )
    }
}

/// How many queries one client may make of the resolver.
///
/// A machine at work makes a handful a second; a browser opening a page with
/// fifty hosts on it makes a burst of perhaps a hundred -- an address of each
/// family for every host, at once. Two hundred a second is several times that,
/// and still two orders of magnitude below what a reflection attack needs to
/// be useful; and the burst is said, because nftables' own is five packets,
/// which drops a page's questions and leaves the browser waiting five seconds
/// to ask again.
pub const RESOLVER: Limit = Limit {
    by: Source::Address,
    counting: Counting::EveryPacket,
    rate: count(200),
    per: Interval::Second,
    burst: count(100),
    counts: "queries from one client",
    reason: "several times a browser opening a page of fifty hosts, two orders of magnitude \
             below what a reflection attack needs",
};

/// The same over TCP, for an answer too long for one packet: a connection
/// each, counted as [`RESOLVER`]'s queries are.
pub const RESOLVER_OVER_TCP: Limit = Limit {
    counting: Counting::NewConnection,
    counts: "the same, over TCP",
    reason: "the resolver's own ceiling, counted by connection: a question over TCP is a \
             handshake and several packets",
    ..RESOLVER
};

/// How often one piece of hardware may ask for an address.
///
/// A client asks when it arrives and then twice per lease. Sixty a minute is a
/// machine rebooting in a loop and still being served; it is nowhere near what
/// it takes to exhaust a pool. The XDP program in front of the stack holds a
/// known client to the same (decision 0086); what bounds a flood of made-up
/// clients is its budget for newcomers, which no rule per address can be.
pub const DHCP: Limit = Limit {
    by: Source::Hardware,
    counting: Counting::EveryPacket,
    rate: count(60),
    per: Interval::Minute,
    burst: count(5),
    counts: "requests from one piece of hardware, which is what a client has before it has an \
             address",
    reason: "a machine rebooting in a loop is still served, and nowhere near what exhausting a \
             pool takes",
};

/// How often one client may ask what time it is.
///
/// A client polls every sixty-four seconds at its most eager. Sixty a minute is
/// sixty times that -- and a client starting up asks several times at once
/// (a burst at its start, as `atomos-time` and every NTP client send), which
/// the burst lets through.
pub const CLOCK: Limit = Limit {
    by: Source::Address,
    counting: Counting::EveryPacket,
    rate: count(60),
    per: Interval::Minute,
    burst: count(8),
    counts: "questions about the time from one client",
    reason: "sixty times a client's most eager poll, with the burst of a client starting up \
             (iburst)",
};

/// How often one client may agree the keys of its clock with this machine
/// (Q-263).
///
/// A client agrees them when it starts, and again when it has used up the
/// cookies they gave it -- eight, one an exchange, most of a day at its most
/// eager. Thirty a minute is a machine restarting its NTP client in a loop
/// and still being served, and a handshake of TLS each is a cost a flood
/// would pay.
pub const CLOCK_KEYS: Limit = Limit {
    by: Source::Address,
    counting: Counting::NewConnection,
    rate: count(30),
    per: Interval::Minute,
    burst: count(5),
    counts: "key exchanges for the clock from one client",
    reason: "a machine restarting its clock in a loop is still served; each exchange is a TLS \
             handshake a flood pays for",
};

/// How often one client may start an SSH connection, and how many at once.
///
/// A person makes one, or a few if they are careless with a terminal. Thirty a
/// minute leaves that untouched and makes a password-guessing run -- which
/// cannot succeed here anyway, since there are no passwords -- pointless as well
/// as slow. The burst is said rather than left to nftables' own five: the
/// prober waits on it after an SSH audit, which opens four connections
/// (atomos-testd's `AUDIT_REFILL`), and a test holds the two to the same
/// numbers.
pub const SSH: Limit = Limit {
    by: Source::Address,
    counting: Counting::NewConnection,
    rate: count(30),
    per: Interval::Minute,
    burst: count(5),
    counts: "attempts from one client",
    reason: "a person's few terminals untouched, a guessing run pointless",
};

/// How often an administrator's `atomos publish` may connect to the
/// receiver of pushed versions (decision 0098): a report every quarter of a
/// minute while it waits, and a push, never a flood -- SSH's numbers.
pub const RECEIVER: Limit = Limit {
    counts: "connections from one client",
    reason: "a report every quarter of a minute while a push waits, never a flood",
    ..SSH
};

/// How often the backup's hub, or a machine fetching back, may connect to
/// the backup's endpoint: a pull is a connection, a dataset and a few
/// listings, never a flood -- SSH's numbers.
pub const BACKUP: Limit = Limit {
    counts: "connections from one client",
    reason: "a pull is a connection, a dataset and a few listings",
    ..SSH
};

/// How often a router pair's partner may begin a connection to this
/// member's failover (decision 0128), the one address its port admits.
///
/// The partner keeps a connection open for each of its threads that asks
/// (four), and sends a heartbeat every two seconds; while this member's Kea
/// is down -- stopped, restarted, or between renewals of its certificate --
/// each heartbeat begins a connection anew, thirty a minute, which SSH's
/// ceiling would spend whole. Twice that, and a burst that lets every
/// thread's connection through with its SYN sent again a few times, once
/// this Kea is back and its partner syncs with it: measured with each
/// member's own ruleset loaded (measurement 0114).
pub const FAILOVER: Limit = Limit {
    by: Source::Address,
    counting: Counting::NewConnection,
    rate: count(120),
    per: Interval::Minute,
    burst: count(30),
    counts: "connections from one client",
    reason: "twice the partner's heartbeats while this member's server is down, and every \
             thread's connection at once when it is back (measurement 0114)",
};

/// How many handshakes one address may begin with a `WireGuard` access or
/// a link between sites, counted by the ruleset on the first word of each
/// datagram ([`Counting::HandshakeBegun`]) -- always, whatever the device's
/// load (Q-036: a limit per client, always). `WireGuard`'s own limiter
/// stays behind it: twenty initiations a second from one address, five at
/// once, but only once the device counts itself under load, with 512
/// handshakes queued (Linux's `ratelimiter.c` and `receive.c`), so that
/// under ordinary load one source had no ceiling at all.
///
/// Sized for a hub whose peers sit behind one translated address -- the
/// branch offices of a carrier's NAT, a company's laptops behind its one
/// public address -- up to 256 of them. A peer begins a handshake every two
/// minutes while it sends (`REKEY_AFTER_TIME`), about two a second for all
/// 256; unanswered -- the hub restarted, its line back -- each tries again
/// every five seconds (`REKEY_TIMEOUT`, with up to a third of a second of
/// jitter) for a minute and a half, 51 a second for all of them, and all
/// 256 begin at once when the line comes back. Sixty a second and 256 at
/// once carry that storm with room to spare; a flood beyond it is dropped
/// before the device spends a key agreement or a cookie on it. A source
/// that does not know the server's public key cannot make an initiation's
/// MAC, and `WireGuard` drops it unanswered.
pub const WIREGUARD: Limit = Limit {
    by: Source::Address,
    counting: Counting::HandshakeBegun,
    rate: count(60),
    per: Interval::Second,
    burst: count(256),
    counts: "handshakes begun from one address",
    reason: "a hub's 256 peers behind one translated address, each trying again every five \
             seconds when the hub is back, all at once when the line returns; the tunnel's own \
             data is never counted, and WireGuard's own limiter stays behind it",
};

/// How often one client may reach a service of the operator's own over TCP
/// (M3.22).
///
/// This project does not know what the program does, so the number is the
/// one ordinary use cannot reach: a browser opens six connections to a host
/// at once, and a page of a hundred files a few dozen; three hundred new
/// connections a second from one address, fifty at once, is not a person.
/// It counts connections, never what is inside one.
pub const SERVICE_OVER_TCP: Limit = Limit {
    by: Source::Address,
    counting: Counting::NewConnection,
    rate: count(300),
    per: Interval::Second,
    burst: count(50),
    counts: "connections from one client",
    reason: "far beyond a browser's six connections to a host, or a page of a hundred files",
};

/// The same over UDP, counted by the packet: a service that streams over UDP
/// may find it too few, which its own slice says, with a field of its own if
/// one is needed.
pub const SERVICE_OVER_UDP: Limit = Limit {
    counting: Counting::EveryPacket,
    counts: "packets from one client",
    reason: "the operator's service is not known to atomos: the ceiling of one that ordinary \
             use cannot reach",
    ..SERVICE_OVER_TCP
};

/// How many packets one client may send the reflector of multicast DNS and
/// SSDP (roadmap M5.68), on each of its ports: a set for each, as a
/// service's -- multicast DNS, SSDP and the answers to the reflector's
/// searches are three rules.
///
/// The reflector holds each sender to its own budget, 20 packets a second
/// and 50 at once (`atomos_reflect::limit::PER_SENDER`), and drops and
/// counts what is over it, where a person reading its journal sees who.
/// This ceiling is the kernel's, deliberately above that one -- five times
/// the rate, and twice the burst -- so that the reflector's own budget is
/// what an ordinary chatty device meets, and this one a flood that should
/// never reach the program at all: a device announcing its services as it
/// joins a network sends a few dozen packets at once, a phone browsing
/// asks a few a second.
pub const REFLECTOR: Limit = Limit {
    by: Source::Address,
    counting: Counting::EveryPacket,
    rate: count(100),
    per: Interval::Second,
    burst: count(100),
    counts: "packets from one client",
    reason: "five times the reflector's own budget for one sender, so that the reflector's \
             budget is what a chatty device meets and this one a flood",
};

/// How many echoes one client may send this machine on a network it serves
/// (Q-255).
///
/// `ping` sends one a second; a monitor that watches a few addresses sends a
/// few. Ten a second, and twenty at once, leaves both untouched and makes
/// this machine no use to somebody who would have it answer a flood.
pub const ECHO: Limit = Limit {
    by: Source::Address,
    counting: Counting::EveryPacket,
    rate: count(10),
    per: Interval::Second,
    burst: count(20),
    counts: "echoes from one client",
    reason: "ping's one a second and a monitor's few untouched; no use as a reflector",
};

/// One opening of every kind there is -- each variant of [`Of`], over each
/// protocol it is opened on -- with no network: what the table of limits
/// and the flood oracles walk, held to every variant by this module's tests.
#[must_use]
pub fn kinds() -> Vec<(Of, Protocol)> {
    vec![
        (Of::Resolver, Protocol::Udp),
        (Of::ResolverOverTcp, Protocol::Tcp),
        (Of::Dhcp, Protocol::Udp),
        (Of::Clock, Protocol::Udp),
        (Of::ClockKeys, Protocol::Tcp),
        (Of::Ssh, Protocol::Tcp),
        (Of::Receiver, Protocol::Tcp),
        (Of::Backup(String::new()), Protocol::Tcp),
        (Of::Failover(String::new()), Protocol::Tcp),
        (Of::WireGuard(String::new()), Protocol::Udp),
        (Of::Link(String::new()), Protocol::Udp),
        (Of::Service(String::new()), Protocol::Tcp),
        (Of::Service(String::new()), Protocol::Udp),
        (Of::Reflector, Protocol::Udp),
        (Of::Cluster(String::new()), Protocol::Tcp),
        (Of::Cluster(String::new()), Protocol::Udp),
    ]
}

impl Of {
    /// What an opening of this kind is for, as a person names it, over
    /// `protocol`.
    #[must_use]
    pub const fn named(&self, protocol: Protocol) -> &'static str {
        match (self, protocol) {
            (Self::Resolver, _) => "DNS, the resolver",
            (Self::ResolverOverTcp, _) => "DNS over TCP",
            (Self::Dhcp, _) => "DHCP",
            (Self::Clock, _) => "NTP, the clock",
            (Self::ClockKeys, _) => "NTS key exchange",
            (Self::Ssh, _) => "SSH",
            (Self::Receiver, _) => "Pushed versions",
            (Self::Backup(_), _) => "Backup endpoint",
            (Self::Failover(_), _) => "DHCP failover of a router pair",
            (Self::WireGuard(_), _) => "WireGuard access",
            (Self::Link(_), _) => "WireGuard link between sites",
            (Self::Service(_), Protocol::Tcp) => "An operator's service over TCP",
            (Self::Service(_), Protocol::Udp) => "An operator's service over UDP",
            (Self::Reflector, _) => "The reflector of multicast DNS and SSDP",
            (Self::Cluster(_), Protocol::Tcp) => "Another member of the cluster over TCP",
            (Self::Cluster(_), Protocol::Udp) => "The pods' tunnel from another member",
        }
    }

    /// The service an opening of this kind is a port of, by the name a bill
    /// of materials gives it (roadmap M4.113): a service of the operator's
    /// by the name its entry gives it; a `WireGuard` access by the network
    /// it makes and a link by its name, each a tunnel of its own; every
    /// other by one word, whatever its transport -- the resolver over UDP
    /// and TCP is one `resolver`, the clock and its keys one `clock`.
    #[must_use]
    pub fn service(&self) -> String {
        match self {
            Self::Resolver | Self::ResolverOverTcp => "resolver".to_owned(),
            Self::Dhcp => "dhcp".to_owned(),
            Self::Clock | Self::ClockKeys => "clock".to_owned(),
            Self::Ssh => "ssh".to_owned(),
            Self::Receiver => "receiver".to_owned(),
            Self::Backup(_) => "backup".to_owned(),
            Self::Failover(_) => "dhcp-failover".to_owned(),
            Self::WireGuard(network) => format!("wireguard-{network}"),
            Self::Link(name) => format!("link-{name}"),
            Self::Service(name) => name.clone(),
            Self::Reflector => "reflector".to_owned(),
            Self::Cluster(_) => "cluster".to_owned(),
        }
    }

    /// Whether atomos runs what answers here, rather than a program the
    /// operator's entry of `services` names.
    #[must_use]
    pub const fn runs_from_atomos(&self) -> bool {
        !matches!(self, Self::Service(_))
    }

    /// Whether whoever uses it has to say who it is first, as each
    /// protocol does it: by a key (SSH, `WireGuard`, the backup's login),
    /// by a certificate of the project's (the receiver's mutual TLS, the
    /// failover's) -- or not on every port, where any client of the
    /// network may ask (DNS, DHCP, NTP and NTS's key exchange, which proves
    /// the server to the client and never the client, the reflector's
    /// multicast) or where a port answers some of its paths unproven: a
    /// cluster's API port, whose `/ping` and `/cacerts` k3s's supervisor
    /// serves to anyone, which the bill's one service of the cluster takes
    /// as its weakest. None for a service of the operator's, whose protocol
    /// atomos does not speak.
    #[must_use]
    pub const fn authenticated(&self) -> Option<bool> {
        match self {
            Self::Ssh
            | Self::Receiver
            | Self::Backup(_)
            | Self::Failover(_)
            | Self::WireGuard(_)
            | Self::Link(_) => Some(true),
            Self::Resolver
            | Self::ResolverOverTcp
            | Self::Dhcp
            | Self::Clock
            | Self::ClockKeys
            | Self::Reflector
            | Self::Cluster(_) => Some(false),
            Self::Service(_) => None,
        }
    }

    /// The one other machine of the project an opening of this kind is
    /// made for and accepted from, by its address: the hub that pulls the
    /// backups or the machine that fetches its own back (Q-454), a pair's
    /// partner (decision 0128), another member of the cluster (decision
    /// 0148). None where any client of the network may ask, and none for a
    /// link, which names its other end by its site, never by an address.
    #[must_use]
    pub fn peer(&self) -> Option<&str> {
        self.peered().map(|(peer, ..)| peer)
    }

    /// What flows between the service and its [`Of::peer`] over
    /// `protocol`: the backups, which leave for the other machine; a
    /// pair's address leases, both ways; a cluster's control plane over TCP
    /// -- the API server, etcd and the kubelet -- and its pods' network
    /// through the tunnel over UDP, both ways. None where the opening has
    /// no peer.
    #[must_use]
    pub fn exchange(&self, protocol: Protocol) -> Option<Exchange<'_>> {
        self.peered()
            .map(|(peer, direction, (over_tcp, over_udp))| Exchange {
                peer,
                direction,
                data: match protocol {
                    Protocol::Tcp => over_tcp,
                    Protocol::Udp => over_udp,
                },
            })
    }

    /// The one decision of which kinds are opened for one other machine of
    /// the project: that machine, which way data goes, and what flows over
    /// TCP and over UDP -- what [`Of::peer`] and [`Of::exchange`] read, so
    /// that a kind has a peer exactly where it has an exchange.
    fn peered(&self) -> Option<(&str, Direction, (&'static str, &'static str))> {
        match self {
            Self::Backup(peer) => Some((peer, Direction::Outbound, ("backups", "backups"))),
            Self::Failover(peer) => Some((
                peer,
                Direction::BiDirectional,
                ("address-leases", "address-leases"),
            )),
            Self::Cluster(peer) => Some((
                peer,
                Direction::BiDirectional,
                ("control-plane", "pod-network"),
            )),
            Self::Resolver
            | Self::ResolverOverTcp
            | Self::Dhcp
            | Self::Clock
            | Self::ClockKeys
            | Self::Ssh
            | Self::Receiver
            | Self::WireGuard(_)
            | Self::Link(_)
            | Self::Service(_)
            | Self::Reflector => None,
        }
    }
}

/// What flows between a service and the one other machine of the project
/// it is opened for ([`Of::exchange`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exchange<'a> {
    /// The other machine, by its address.
    pub peer: &'a str,
    /// Which way the data goes, seen from the service.
    pub direction: Direction,
    /// What flows, by its name: `backups`, `address-leases`,
    /// `control-plane`, `pod-network`.
    pub data: &'static str,
}

/// Which way data goes, seen from the service it flows through. A fact of
/// the configuration, said in no format: the build record writes it as
/// CycloneDX's own direction, which the engine maps it to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Direction {
    /// Out of it, to the other machine.
    Outbound,
    /// Both ways.
    BiDirectional,
}

/// How often another member of the cluster may begin a connection to one
/// of its ports (decision 0148), the one address each admits -- the
/// member's own connections and its pods', which it masquerades as itself
/// (flannel's `ipMasq`) and holds to their share ([`PODS_TO_A_SERVER`]).
///
/// etcd's peers and the API servers keep their connections open; what
/// begins many at once is a member that started again, whose kubelet,
/// controllers and watches connect anew together -- a few dozen. Ten a
/// second, and two hundred at once, lets that through many times over and
/// still holds a member that was taken over to a rate no flood is.
pub const CLUSTER_OVER_TCP: Limit = Limit {
    by: Source::Address,
    counting: Counting::NewConnection,
    rate: count(600),
    per: Interval::Minute,
    burst: count(200),
    counts: "connections from one member",
    reason: "a member that started again connects anew at once many times over, and one taken \
             over is held to a rate no flood is",
};

/// The same for the pods' tunnel, over UDP: each flow a member starts,
/// counted as [`CLUSTER_OVER_TCP`]'s connections are.
pub const CLUSTER_OVER_UDP: Limit = Limit {
    counts: "flows started from one member",
    ..CLUSTER_OVER_TCP
};

/// What a member's pods may begin towards another member's API server
/// (decision 0148 as amended 2026-12-31; attack-r26's T2): counted on the
/// member as each connection leaves it, before it is masqueraded as the
/// member's own, and after the forward chain and the cluster's policies
/// have judged it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PodsShare {
    /// What one pod may begin, by its address: so that one pod starves
    /// neither the member nor the other pods -- `KubeVirt`'s controllers, a
    /// sidecar -- whose watches reconnect after a server started again.
    pub each: Limit,
    /// What the member's pods may begin together: the share of what the
    /// other member admits from this one ([`CLUSTER_OVER_TCP`]), the rest
    /// the member's own reserve ([`PodsShare::reserve`]).
    pub together: Limit,
}

impl PodsShare {
    /// What the other member admits from this one that its pods cannot
    /// take: the member's own reserve, as `(rate, burst)` over the
    /// admitted limit's interval -- none where the share is no part of it.
    #[must_use]
    pub const fn reserve(&self, admitted: &Limit) -> Option<(u32, u32)> {
        if !matches!(
            (admitted.per, self.together.per),
            (Interval::Minute, Interval::Minute) | (Interval::Second, Interval::Second)
        ) {
            return None;
        }
        let (Some(rate), Some(burst)) = (
            admitted.rate.get().checked_sub(self.together.rate.get()),
            admitted.burst.get().checked_sub(self.together.burst.get()),
        ) else {
            return None;
        };
        Some((rate, burst))
    }
}

/// The most SYNs a member sent to another member's API server in any ten
/// seconds, measured -- each a packet the other member counts against
/// [`CLUSTER_OVER_TCP`] until its connection is answered, a retransmission
/// as much as a new connection -- and so what [`PODS_TO_A_SERVER`] leaves
/// the member must hold at once ([`PodsShare::reserve`]). The cluster's
/// QEMU test of 2026-12-31 (block podbridge's fix round 1; every SYN to
/// port 6443 counted at the sender's output and the receiver's input, the
/// claims' own traffic kept out of the windows): a member whose server
/// started again was sent 14 SYNs by each other member, 7 of them in ten
/// seconds, one connection retrying each second while it was down; a
/// member started again sent 4 to the server it did not join through
/// within 212 s, one at a time (where it joined, its count shares a window
/// with a claim's own 40 connections and one pod's flood: 109, 71 in ten
/// seconds, an upper bound); a k3s started again sent and received 1 from
/// each other server; a member whose server held still for a minute sent 3
/// in the minute after. The pods' own watches reconnect once pods run
/// (roadmap M5.9), which sets the share anew.
pub const MEMBER_RECONNECTS: u32 = 7;

/// The pods' share of another member's API server ([`PodsShare`]): half of
/// what that member admits from this one, and the other half the member's
/// own -- its tunnels to the servers, its supervisor's requests, its
/// start's join --, a pod a tenth of it. Half is the member's as the
/// measurement allows: its reserve, 100 at once and five a second, holds
/// the most SYNs a member was measured to send a server in ten seconds
/// ([`MEMBER_RECONNECTS`], 7) many times over, and even the upper bound
/// of a member's start at the server it joins through, 71, which shared
/// its window with a claim's deliberate connections.
pub const PODS_TO_A_SERVER: PodsShare = PodsShare {
    each: Limit {
        by: Source::Address,
        counting: Counting::NewConnection,
        rate: count(60),
        per: Interval::Minute,
        burst: count(20),
        counts: "connections from one pod",
        reason: "one pod's watches begin anew together after a server started again, and one \
                 pod's flood leaves the other pods their share",
    },
    together: Limit {
        by: Source::Address,
        counting: Counting::NewConnection,
        rate: count(300),
        per: Interval::Minute,
        burst: count(100),
        counts: "connections from the member's pods together",
        reason: "the pods' flood leaves the member its own half of what each other member \
                 admits from it",
    },
};

/// Every limit a machine can have, with what it guards as a person names
/// it, in the order the manual lists them: one row for each kind of opening
/// ([`kinds`]) and the echo.
#[must_use]
pub fn table() -> Vec<(&'static str, Limit)> {
    kinds()
        .iter()
        .map(|(of, protocol)| (of.named(*protocol), Limit::of(of, *protocol)))
        .chain([("Echo (ping)", ECHO)])
        .collect()
}

/// [`table`] as the manual's Markdown table: what is guarded, what counts as
/// one source, the ceiling and why.
#[must_use]
pub fn table_markdown() -> String {
    let mut out = String::from(
        "| Service | Counted per | Ceiling per source | Why this number |\n| --- | --- | --- | --- |\n",
    );
    for (service, limit) in table() {
        let by = match (limit.by, limit.counting) {
            (Source::Hardware, _) => "hardware address, every request",
            (Source::Address, Counting::EveryPacket) => "address, every packet",
            (Source::Address, Counting::HandshakeBegun) => "address, every handshake begun",
            (Source::Address, Counting::NewConnection) => "address, every new connection",
        };
        let _ = writeln!(
            out,
            "| {service} | {by} | {} | {} |",
            limit.said(),
            limit.reason
        );
    }
    out
}

/// The port SSH answers on. Not configurable: a non-standard port is
/// obscurity, and the firewall already decides who may reach it. One
/// number: the firewall opens it, the ssh module tells the server it as
/// `Port`, and the claims ask the server's own reading and the network for
/// it.
pub const SSH_PORT: u16 = 22;

/// The port the SSDP reflector sends its searches from, on each network
/// whose announcements it reflects, and the answers come back to: an SSDP
/// device answers a search at the port it came from (UDA 2.0 section
/// 1.3.3), and the connection tracker takes no answer from a device's own
/// address for the reply to a search sent to the group, so the port is
/// opened there. Above Linux's ephemeral range, 32768 to 60999
/// (`net.ipv4.ip_local_port_range`), so that nothing else on the router is
/// handed it as its source port and answered there; and the reflector's
/// alone.
pub const REFLECTOR_SEARCH_PORT: u16 = 61_900;

/// The subnet an opening on `network` is accepted from, where it is narrowed
/// to one: on a network the internet is behind and does not reach into
/// (Q-330), its own IPv4 subnet -- and, where IPv6 is on there
/// ([`crate::ipv6::permitted`]), its link's IPv6 neighbours
/// ([`atomos_ip_address::IPV6_LINK_LOCAL`]), never an IPv6 address from beyond the
/// link. Behind a router that translates addresses, IPv4 is shielded and
/// IPv6 often is not, and a machine never relies on somebody else's
/// firewall alone. `None` on every other network, where the interface is
/// what an opening is accepted on.
#[must_use]
pub fn within(config: &Config, network: &str) -> Option<String> {
    config
        .networks
        .iter()
        .find(|declared| declared.name.value == network)
        .filter(|declared| declared.internet() == Internet::Outbound)
        .and_then(Network::inward_subnet)
}

/// What a network this machine provides is served on: each opening of
/// what atomos serves there ([`Network::served`], roadmap M3.172) -- its
/// resolver, its addresses where it hands them out, its clock.
fn served(config: &Config) -> Vec<Opening> {
    let mut out = Vec::new();
    for network in &config.networks {
        let served = network.served();
        for (service, protocol, port, because, of) in [
            (
                Served::Dns,
                Protocol::Udp,
                53,
                "the resolver this machine runs",
                Of::Resolver,
            ),
            (
                Served::Dns,
                Protocol::Tcp,
                53,
                "the same, for an answer too long for one packet",
                Of::ResolverOverTcp,
            ),
            (
                Served::Dhcp,
                Protocol::Udp,
                67,
                "the addresses this machine hands out",
                Of::Dhcp,
            ),
            (
                Served::Ntp,
                Protocol::Udp,
                123,
                "the clock this machine keeps",
                Of::Clock,
            ),
            // NTS beside it: a machine that serves a network has the
            // domain the internal CA vouches for (Q-263, Q-278).
            (
                Served::Ntp,
                Protocol::Tcp,
                crate::schema::time::NTS_KE,
                "the keys of the clock this machine keeps, over NTS",
                Of::ClockKeys,
            ),
        ] {
            if !served.contains(&service) {
                continue;
            }
            out.push(Opening::new(
                (network.name.value.clone(), protocol, port),
                because.to_owned(),
                of,
                Origin::placed("networks.role", &network.role),
            ));
        }
    }
    out
}

/// The networks this machine answers an echo on (Q-255): the ones it serves
/// -- never one the internet is behind, which is always a network somebody
/// else runs (Q-330). An echo is how a client asks whether the machine that
/// gave it its address is there.
#[must_use]
pub fn echoed(config: &Config) -> Vec<&str> {
    config
        .networks
        .iter()
        .filter(|network| network.role.value == Role::Provider)
        .map(|network| network.name.value.as_str())
        .collect()
}

/// The networks an administrator's `atomos publish` reaches this machine's
/// receiver from (decision 0098), on [`RECEIVE_PORT`], each where
/// `updates.reachable_from` names it, where the receiver runs, and none
/// otherwise: [`Config::pushed_from`]'s, which the claims read.
fn pushed_from(config: &Config) -> Vec<&atomos_yaml::Spanned<String>> {
    if !config.receives_pushes() {
        return Vec::new();
    }
    config
        .reachable_from()
        .map_or_else(Vec::new, |written| written.value.iter().collect())
}

/// Why a service's opening is there: the service, the protocol it speaks
/// there ([`crate::protocols::Spoken::protocol_name`]), and this file's asking.
fn asked_for(service: &str, spoken: &crate::protocols::Spoken) -> String {
    format!(
        "service {service} ({}), which this file asked for",
        spoken.protocol_name()
    )
}

/// Everything the configuration asks to be reachable on this machine, and
/// nothing else -- sorted, so that two configurations asking for the same
/// thing open it the same way and are cached alike (§13).
#[must_use]
pub fn openings(config: &Config) -> Vec<Opening> {
    let mut out = served(config);

    if let Some(ssh) = &config.ssh {
        for network in &ssh.reachable_from.value {
            out.push(Opening::new(
                (network.value.clone(), Protocol::Tcp, SSH_PORT),
                "ssh, which this file asked for".to_owned(),
                Of::Ssh,
                Origin::placed("ssh.reachable_from", network),
            ));
        }
    }

    // The receiver of pushed versions, on each network that reaches it.
    for network in pushed_from(config) {
        out.push(Opening::new(
            (network.value.clone(), Protocol::Tcp, RECEIVE_PORT),
            "the versions an administrator pushes, over mutual TLS".to_owned(),
            Of::Receiver,
            Origin::placed("updates.reachable_from", network),
        ));
    }

    // Each service of the operator's own, once for every port on every
    // network it names (M3.22) -- the one the internet reaches into among
    // them, where the configuration names it (Q-336).
    for service in &config.services {
        for (port, spoken) in service.ports() {
            for network in &service.reachable_from {
                out.push(Opening::new(
                    (network.value.clone(), port.protocol, port.number),
                    asked_for(&service.name.value, &spoken.value),
                    Of::Service(service.name.value.clone()),
                    Origin::placed("services.reachable_from", network),
                ));
            }
        }
    }

    out.extend(backed_up(config));

    // A pair's DHCP failover, on each network it hands addresses out on,
    // from the partner's own address there alone (decision 0128): its
    // certificate says the rest, and nothing else on the network reaches the
    // listener.
    if let Some(pair) = &config.pair {
        for shared in config.failovers() {
            out.push(Opening::new(
                (
                    shared.network.clone(),
                    Protocol::Tcp,
                    crate::project::FAILOVER_PORT,
                ),
                format!(
                    "DHCP failover, for {} at {} alone",
                    pair.partner, shared.partner
                ),
                Of::Failover(shared.partner.clone()),
                Origin::in_the_project("machines.instances", Some(pair.entered.line)),
            ));
        }
    }

    cluster(config, &mut out);

    // Each WireGuard access, from the network the internet reaches into and
    // nowhere else: its port is what the outside reaches it on (Q-132) --
    // from each, where the machine goes out by several (Q-272), as the one
    // it is reached by is the one its way out is.
    for public in config
        .networks
        .iter()
        .filter(|network| network.marked_exposed().is_some())
    {
        for access in &config.wireguard {
            out.push(Opening::new(
                (
                    public.name.value.clone(),
                    Protocol::Udp,
                    access.port_or_default(),
                ),
                format!("WireGuard into {}", access.network.value),
                Of::WireGuard(access.network.value.clone()),
                Origin::placed("wireguard.network", &access.network),
            ));
        }
        // And each link's, which its other end reaches it on -- or answers
        // on, where this end is the one that dials (Q-274).
        for link in &config.links {
            out.push(Opening::new(
                (public.name.value.clone(), Protocol::Udp, link.port),
                format!("WireGuard link {} to {}", link.name, link.peer.name),
                Of::Link(link.name.clone()),
                Origin::in_the_project("links.name", Some(link.entered.line)),
            ));
        }
    }

    out.extend(reflected(config));

    out.sort();
    out.dedup_by(|later, earlier| later.opens_as(earlier));
    for opening in &mut out {
        opening.origin.attribute(config);
    }
    out
}

/// The backup's endpoint, on each network its hub or a machine it pulls
/// reaches it from, and from that one address alone (Q-454): the key that
/// may log in there says the same, and the endpoint is reached by nobody
/// else. The hub is the machine's site's, where the project enters the
/// machine; what a hub pulls is where its own file says it holds.
fn backed_up(config: &Config) -> Vec<Opening> {
    let Some(backup) = &config.backup else {
        return Vec::new();
    };
    backup
        .to
        .iter()
        .map(|hub| {
            let site = Origin::in_the_project("machines.site", Some(backup.entered.line));
            (hub.network.clone(), hub.address.clone(), site)
        })
        .chain(backup.holding.iter().flat_map(|holding| {
            holding.sources.iter().map(|source| {
                let holds = Origin::declared("pools.holds", holding.at.line);
                (source.network.clone(), source.address.clone(), holds)
            })
        }))
        .map(|(network, address, origin)| {
            Opening::new(
                (network, Protocol::Tcp, crate::schema::backup::PORT),
                format!("the backup's endpoint, for {address} alone"),
                Of::Backup(address),
                origin,
            )
        })
        .collect()
}

/// What the reflector hears (roadmap M5.68): multicast DNS and SSDP on each
/// network that takes part in a pair, and the answers to its searches on
/// each one whose announcements it reflects -- nothing where nothing is
/// reflected, where it is not installed.
fn reflected(config: &Config) -> Vec<Opening> {
    let pairs = crate::reflection::pairs(config);
    let mut out = Vec::new();
    for network in crate::reflection::networks_of(config, &pairs) {
        for (port, because) in [
            (MDNS_PORT, "the reflector's multicast DNS"),
            (SSDP_PORT, "the reflector's SSDP"),
        ] {
            out.push(Opening::new(
                (network.name.clone(), Protocol::Udp, port),
                because.to_owned(),
                Of::Reflector,
                Origin::located("networks.name", network.entered),
            ));
        }
        if pairs.iter().any(|pair| pair.announcer == network.name) {
            out.push(Opening::new(
                (network.name, Protocol::Udp, REFLECTOR_SEARCH_PORT),
                "the answers to the SSDP searches the reflector sends".to_owned(),
                Of::Reflector,
                Origin::located("networks.name", network.entered),
            ));
        }
    }
    out
}

/// Multicast DNS's port (RFC 6762 section 3).
pub const MDNS_PORT: u16 = 5353;

/// SSDP's port (UDA 2.0 section 1.1.2).
pub const SSDP_PORT: u16 = 1900;

/// One client of a network whose clients are kept apart reaching a machine
/// of the project on it, through this machine, its provider (Q-492): what
/// the provider lets through from one client to another, and nothing else.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hairpin {
    /// The network, which is also its interface.
    pub network: String,
    /// The machine reached, by its host name.
    pub machine: String,
    /// Its address there.
    pub address: String,
    /// TCP or UDP.
    pub protocol: Protocol,
    /// The port.
    pub port: u16,
    /// The one client it is let through from, where the machine's opening is
    /// narrowed to one.
    pub source: Option<String>,
    /// Why the machine opens it.
    pub because: String,
}

impl Hairpin {
    /// The id of the claim that holds it on the running machine:
    /// `firewall:hairpin/<network>/<machine>/<protocol>/<port>`, and
    /// `/from/<sender>` where the opening is narrowed to one -- a backup hub
    /// pulls from several sources on one network, each let through alone.
    #[must_use]
    pub fn claim(&self) -> String {
        format!(
            "firewall:hairpin/{}/{}/{}/{}{}",
            self.network,
            self.machine,
            self.protocol.word(),
            self.port,
            self.source
                .as_ref()
                .map_or_else(String::new, |source| format!("/from/{source}"))
        )
    }

    /// What a packet is matched by, as the ruleset writes it and `nft list
    /// ruleset` prints it: its sender where the opening is narrowed to one,
    /// the machine's address and the port.
    #[must_use]
    pub fn matched(&self) -> String {
        let source = self
            .source
            .as_ref()
            .map_or_else(String::new, |source| format!("ip saddr {source} "));
        format!(
            "{source}ip daddr {} {} dport {}",
            self.address,
            self.protocol.word(),
            self.port
        )
    }
}

/// What `route` carries (Q-255): `None` for every TCP and UDP port, as a
/// route naming no `ports` permits, else the ports it names, each once, in
/// the order it names them. The one reading of a route's ports: the
/// firewall's forward chain and the reflector's pairs (decision 0284) both
/// take it, so that what crosses and what is announced across never
/// drift apart.
#[must_use]
pub fn carried(route: &Route) -> Option<Vec<(Protocol, u16)>> {
    if route.ports.is_empty() {
        return None;
    }
    let mut out: Vec<(Protocol, u16)> = Vec::new();
    // Level one accepted every port, so each one parses.
    for port in route
        .ports
        .iter()
        .filter_map(|port| parse_port(&port.value))
    {
        if !out.contains(&(port.protocol, port.number)) {
            out.push((port.protocol, port.number));
        }
    }
    Some(out)
}

/// What this machine lets through from one client of a network it provides
/// to another, where the network keeps its clients apart (Q-492): each
/// opening of every machine of the project on it, at that machine's address
/// there -- read from the machine's own openings, told as the project is
/// assembled ([`crate::project::Neighbour::openings`]), never written twice.
/// Sorted, each once.
#[must_use]
pub fn hairpins(config: &Config) -> Vec<Hairpin> {
    let mut out = Vec::new();
    for network in config
        .networks
        .iter()
        .filter(|network| network.keeps_clients_apart())
    {
        for neighbour in &network.neighbours {
            let Some(address) = neighbour.address() else {
                continue;
            };
            for reached in &neighbour.openings {
                out.push(Hairpin {
                    network: network.name.value.clone(),
                    machine: neighbour.name.clone(),
                    address: address.to_owned(),
                    protocol: reached.protocol,
                    port: reached.port,
                    source: reached.source.clone(),
                    because: reached.because.clone(),
                });
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Whether this machine is the standby of a router pair: member B, which
/// serves no client while its partner does (decision 0128).
pub(crate) fn standby(config: &Config) -> bool {
    config
        .pair
        .as_ref()
        .is_some_and(|pair| pair.member.stands_by())
}

/// What the internet reaches on this machine (Q-336, STD-SEC-52): every
/// opening on a network the internet reaches into, and nothing else -- the
/// one list the build's summary says (`exposure`), the risk analysis weighs
/// and the scan from outside holds the running machine to: open exactly
/// those of it a scanner sees answer ([`Opening::answers_a_scanner`]),
/// `firewall:answers/<network>` of each such network.
#[must_use]
pub fn internet_reachable(config: &Config) -> Vec<Opening> {
    openings(config)
        .into_iter()
        .filter(|opening| config.is_exposed(&opening.from))
        .collect()
}

/// What each other member of its cluster asks of it, on the cluster's
/// network and from that member's address alone (decision 0148): the API
/// server, etcd's clients and peers, the kubelet and the pods' tunnel. The
/// cluster's authorities say the rest, and nothing else on the network
/// reaches any of them.
fn cluster(config: &Config, out: &mut Vec<Opening>) {
    if let Some(cluster) = &config.cluster {
        for member in cluster.others(config.name.value.as_reference()) {
            for (protocol, port, what) in [
                (Protocol::Tcp, crate::project::API_PORT, "the API server"),
                (
                    Protocol::Tcp,
                    crate::project::ETCD_CLIENT_PORT,
                    "etcd's clients",
                ),
                (
                    Protocol::Tcp,
                    crate::project::ETCD_PEER_PORT,
                    "etcd's peers",
                ),
                (Protocol::Tcp, crate::project::KUBELET_PORT, "the kubelet"),
                (
                    Protocol::Udp,
                    crate::project::POD_TUNNEL_PORT,
                    "the pods' tunnel",
                ),
            ] {
                out.push(Opening::new(
                    (cluster.network.clone(), protocol, port),
                    format!(
                        "{what} of the cluster {}, for {} at {} alone",
                        cluster.name, member.name, member.address
                    ),
                    Of::Cluster(member.address.clone()),
                    Origin::in_the_project("sites.cluster", Some(cluster.entered.line)),
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Counting, Interval, Limit, MEMBER_RECONNECTS, Of, PODS_TO_A_SERVER, PodsShare, Protocol,
        carried, kinds, table, table_markdown,
    };
    use crate::schema::firewall::Route;

    #[test]
    fn a_port_a_route_names_twice_is_carried_once_in_the_order_written() {
        // Technique: boundary value -- a port written twice in one entry,
        // which a project's assembly refuses ("is written twice in one
        // entry") and the entry as read still holds. Oracle: `carried`'s
        // contract, the one reading the forward chain and the reflector's
        // pairs share: each port once, in the order the route names them;
        // none for a route that names none, every port.
        let route = |text: &str| -> Route {
            atomos_yaml::read(text).unwrap_or_else(|error| panic!("{}", crate::parser_said(&error)))
        };
        assert_eq!(
            carried(&route(
                "from: a\nto: c\nports: [tcp/631, udp/5353, tcp/631]\n"
            )),
            Some(vec![(Protocol::Tcp, 631), (Protocol::Udp, 5353)])
        );
        assert_eq!(carried(&route("from: a\nto: c\n")), None);
    }

    /// The variant `of` is, by position: an exhaustive match, so that a new
    /// kind of opening stops this test's build until it is placed here.
    const fn ordinal(of: &Of) -> usize {
        match of {
            Of::Resolver => 0,
            Of::ResolverOverTcp => 1,
            Of::Dhcp => 2,
            Of::Clock => 3,
            Of::ClockKeys => 4,
            Of::Ssh => 5,
            Of::Receiver => 6,
            Of::WireGuard(_) => 7,
            Of::Link(_) => 8,
            Of::Service(_) => 9,
            Of::Backup(_) => 10,
            Of::Failover(_) => 11,
            Of::Reflector => 12,
            Of::Cluster(_) => 13,
        }
    }

    #[test]
    fn every_kind_of_opening_is_walked_and_has_a_limit_of_its_own_kind() {
        // Verifies: STD-SEC-53
        // Class: C.
        // Every service limited (Q-036).
        // Technique: exhaustive enumeration over the kinds (oracle: the compiler's
        // exhaustive match in `ordinal`).
        let mut seen: Vec<usize> = kinds().iter().map(|(of, _)| ordinal(of)).collect();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(
            seen,
            (0..=ordinal(&Of::Cluster(String::new()))).collect::<Vec<_>>()
        );
        // A service opened on both protocols is walked on both.
        for protocol in [Protocol::Tcp, Protocol::Udp] {
            assert!(
                kinds()
                    .iter()
                    .any(|(of, on)| matches!(of, Of::Service(_)) && *on == protocol)
            );
        }
        // Every row of the manual's table is a kind's, and the echo.
        assert_eq!(table().len(), kinds().len() + 1);
    }

    /// Every kind of opening, on each transport it is opened on ([`kinds`]),
    /// with a peer for the kinds that carry one.
    fn walked() -> Vec<(Of, Protocol)> {
        let peer = |of: Of| match of {
            Of::Backup(_) => Of::Backup(PEER.to_owned()),
            Of::Failover(_) => Of::Failover(PEER.to_owned()),
            Of::Cluster(_) => Of::Cluster(PEER.to_owned()),
            Of::WireGuard(_) => Of::WireGuard("roaming".to_owned()),
            Of::Link(_) => Of::Link("branch".to_owned()),
            Of::Service(_) => Of::Service("wiki".to_owned()),
            other => other,
        };
        kinds()
            .into_iter()
            .map(|(of, protocol)| (peer(of), protocol))
            .collect()
    }

    /// The other machine of the project [`walked`]'s kinds are opened for.
    const PEER: &str = "192.0.2.7";

    #[test]
    fn every_kind_of_opening_names_its_service_and_whether_its_callers_prove_who_they_are() {
        // Verifies: REQ-SEC-236
        // Class: C.
        // Technique: exhaustive enumeration over the kinds and their
        // transports, against a table written from the protocols (oracle:
        // whether a client proves itself before it is served -- SSH's user
        // authentication, RFC 4252; WireGuard's static keys, its whitepaper
        // section 5; TLS's client certificate, RFC 9846 section 4.5.1, for
        // the receiver and the failover; none in DNS, RFC 1035, DHCP, RFC
        // 2131, NTP, RFC 5905, or NTS's key exchange, which proves the
        // server alone, RFC 8915 section 4; and not on every path of a
        // cluster's API port, where k3s's supervisor serves `/ping` and
        // `/cacerts` to a client with no certificate).
        let expected = [
            ("resolver", Some(false)),
            ("resolver", Some(false)),
            ("dhcp", Some(false)),
            ("clock", Some(false)),
            ("clock", Some(false)),
            ("ssh", Some(true)),
            ("receiver", Some(true)),
            ("backup", Some(true)),
            ("dhcp-failover", Some(true)),
            ("wireguard-roaming", Some(true)),
            ("link-branch", Some(true)),
            ("wiki", None),
            ("wiki", None),
            ("reflector", Some(false)),
            ("cluster", Some(false)),
            ("cluster", Some(false)),
        ];
        let walked = walked();
        assert_eq!(walked.len(), expected.len());
        for ((of, protocol), (service, authenticated)) in walked.iter().zip(expected) {
            assert_eq!(
                (of.service().as_str(), of.authenticated()),
                (service, authenticated),
                "{of:?} over {protocol:?}"
            );
            assert_eq!(
                of.runs_from_atomos(),
                service != "wiki",
                "{of:?}: the operator's service alone is not atomos's"
            );
        }
    }

    #[test]
    fn every_kind_of_opening_names_the_one_machine_it_is_for_and_what_flows_between_them() {
        // Verifies: REQ-SEC-236
        // Class: C.
        // Technique: exhaustive enumeration over the kinds and their
        // transports (oracle: the peers the openings are made for and what
        // passes between them -- the backups pulled or fetched back, Q-454;
        // a pair's leases, decision 0128; a cluster's control plane and its
        // pods' tunnel, decision 0148).
        use super::Direction::{BiDirectional, Outbound};
        let exchanged = |of: &Of, protocol| match (of, protocol) {
            (Of::Backup(_), _) => Some((Outbound, "backups")),
            (Of::Failover(_), _) => Some((BiDirectional, "address-leases")),
            (Of::Cluster(_), Protocol::Tcp) => Some((BiDirectional, "control-plane")),
            (Of::Cluster(_), Protocol::Udp) => Some((BiDirectional, "pod-network")),
            _ => None,
        };
        let mut peered = 0;
        for (of, protocol) in walked() {
            let expected = exchanged(&of, protocol);
            peered += usize::from(expected.is_some());
            assert_eq!(of.peer(), expected.map(|_| PEER), "{of:?}");
            assert_eq!(
                of.exchange(protocol),
                expected.map(|(direction, data)| super::Exchange {
                    peer: PEER,
                    direction,
                    data
                }),
                "{of:?} over {protocol:?}"
            );
        }
        assert_eq!(peered, 4, "the backup, the failover and the cluster's two");
    }

    #[test]
    fn a_count_is_one_at_the_least() {
        // Verifies: STD-SEC-53
        // Class: C.
        // Technique: boundary values, one
        // and zero (oracle: a limit of no packet is none).
        assert_eq!(super::count(1).get(), 1);
        assert!(std::panic::catch_unwind(|| super::count(0)).is_err());
    }

    /// Verifies: M5.157. Technique: exhaustive. Oracle: specification.
    /// Inputs: every limit the openings derive.
    ///
    /// The pods' share (decision 0148 as amended 2026-12-31, attack-r26's
    /// T2): what a member's pods may begin towards another member's API
    /// server is below what that member admits from it, each pod's below
    /// all of theirs, and what is left the member's own holds its
    /// reconnects.
    #[test]
    fn the_pods_share_leaves_every_server_s_limit_the_member_s_reconnects() {
        let share = PODS_TO_A_SERVER;
        let mut asked = 0;
        for (of, protocol) in kinds() {
            if !matches!((&of, protocol), (Of::Cluster(_), Protocol::Tcp)) {
                continue;
            }
            asked += 1;
            let admitted = Limit::of(&of, protocol);
            assert!(share.together.rate < admitted.rate, "{of:?}");
            assert!(share.together.burst < admitted.burst, "{of:?}");
            let (rate, burst) = share.reserve(&admitted).expect("a share of the limit");
            // The member's reconnects come at once: its reserve holds them
            // as a burst, and refills.
            assert!(burst >= MEMBER_RECONNECTS, "{of:?}: {burst}");
            assert!(rate > 0, "{of:?}");
        }
        assert_eq!(asked, 1);
        assert!(share.each.rate < share.together.rate);
        assert!(share.each.burst < share.together.burst);
        assert_eq!(share.each.counting, Counting::NewConnection);
        assert_eq!(share.together.counting, Counting::NewConnection);
    }

    /// Verifies: M5.157. Technique: partition. Oracle: specification.
    /// Inputs: [`PodsShare::reserve`]'s -- the same interval, by the
    /// minute and by the second; intervals apart; a share above the limit by
    /// its rate, and by its burst. Decided by: its contract (no reserve where
    /// the share is no part of the limit).
    #[test]
    fn a_reserve_is_what_a_share_of_the_same_interval_leaves() {
        let limit = |rate: u32, per: Interval, burst: u32| Limit {
            rate: super::count(rate),
            per,
            burst: super::count(burst),
            ..super::CLUSTER_OVER_TCP
        };
        let share = |together: Limit| PodsShare {
            each: together,
            together,
        };
        let minute = limit(600, Interval::Minute, 200);
        assert_eq!(
            share(limit(300, Interval::Minute, 100)).reserve(&minute),
            Some((300, 100))
        );
        assert_eq!(
            share(limit(5, Interval::Second, 3)).reserve(&limit(10, Interval::Second, 4)),
            Some((5, 1))
        );
        assert_eq!(share(limit(5, Interval::Second, 3)).reserve(&minute), None);
        assert_eq!(
            share(limit(300, Interval::Minute, 100)).reserve(&limit(10, Interval::Second, 400)),
            None
        );
        assert_eq!(
            share(limit(601, Interval::Minute, 100)).reserve(&minute),
            None
        );
        assert_eq!(
            share(limit(300, Interval::Minute, 201)).reserve(&minute),
            None
        );
    }

    #[test]
    fn a_limit_is_counted_per_source_and_said_as_nftables_and_a_person_say_it() {
        // Verifies: STD-SEC-53
        // Class: C.
        // Technique: boundary values of
        // the bucket (oracle: nftables' grammar for `limit rate over`,
        // nft(8)).
        let ssh = Limit::of(&Of::Ssh, Protocol::Tcp);
        assert_eq!(ssh.nft(), "30/minute burst 5 packets");
        assert_eq!(ssh.said(), "30 a minute, 5 at once");
        let resolver = Limit::of(&Of::Resolver, Protocol::Udp);
        assert_eq!(resolver.nft(), "200/second burst 100 packets");
        assert_eq!(super::Interval::Minute.seconds(), 60);
        assert_eq!(super::Interval::Second.seconds(), 1);
        // A tunnel's handshakes are counted by what they carry, nothing
        // else is.
        for (of, protocol) in kinds() {
            let limit = Limit::of(&of, protocol);
            assert_eq!(
                limit.counting == Counting::HandshakeBegun,
                matches!(of, Of::WireGuard(_) | Of::Link(_)),
                "{of:?}"
            );
            assert!(
                !limit.counts.is_empty() && !limit.reason.is_empty(),
                "{of:?}"
            );
        }
    }

    #[test]
    fn the_manual_s_table_says_each_limit_by_what_keeps_and_counts_it() {
        // Verifies: STD-SEC-53
        // Class: C.
        // Each limit documented with its
        // reason (§12). Technique: one row per kind and the echo, and a
        // partition of the ways a source is counted -- hardware address,
        // new connection, packet, WireGuard's own (oracle: each protocol's
        // unit of a request: RFC 2131's client before its address, TCP's
        // handshake, NTP's datagram).
        let table = table_markdown();
        let rows: Vec<&str> = table.lines().collect();
        assert_eq!(rows.len(), 2 + kinds().len() + 1, "{table}");
        assert!(rows[0].starts_with("| Service | Counted per |"), "{table}");
        for (service, counted) in [
            ("| DHCP |", "| hardware address, every request |"),
            ("| SSH |", "| address, every new connection |"),
            ("| NTP, the clock |", "| address, every packet |"),
            ("| WireGuard access |", "| address, every handshake begun |"),
        ] {
            let row = rows
                .iter()
                .find(|row| row.starts_with(service))
                .copied()
                .unwrap_or_default();
            assert!(row.contains(counted), "{service}: {row}\n{table}");
        }
    }
}
