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

use atomos_ip_address::Family;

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
    /// The same over TLS (DNS over TLS, RFC 7858), port 853: what the
    /// project's machines ask it by, under its name there (Q-634).
    ResolverOverTls,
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

    /// How many handshakes one address may begin here at once, where its
    /// connections are counted ([`HANDSHAKES_BEGUN`]): the endpoint of one
    /// partner as many as the table bears of it
    /// ([`HANDSHAKES_BEGUN_AT_ONCE_OF_ONE_PARTNER`]), every other as many as
    /// a client's conversations ([`HANDSHAKES_BEGUN_AT_ONCE`]).
    #[must_use]
    pub const fn handshakes_begun_at_once(&self) -> u32 {
        match self.of {
            Of::Backup(_) | Of::Failover(_) => HANDSHAKES_BEGUN_AT_ONCE_OF_ONE_PARTNER,
            Of::Resolver
            | Of::ResolverOverTcp
            | Of::ResolverOverTls
            | Of::Dhcp
            | Of::Clock
            | Of::ClockKeys
            | Of::Ssh
            | Of::Receiver
            | Of::WireGuard(_)
            | Of::Link(_)
            | Of::Service(_)
            | Of::Reflector
            | Of::Cluster(_) => HANDSHAKES_BEGUN_AT_ONCE,
        }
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

/// What a limit counts of a sender, and so what a sender's ceiling is spent
/// by: where the protocol lets the sender prove its address, only what
/// the address has proven -- never what anybody else can send in its name
/// (§12, Q-036: a ceiling per client, not per address claimed; attack-r9-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Counting {
    /// Every packet: a service with no connections, where a packet *is* a
    /// request. A datagram proves nothing of its sender's address; only the
    /// service's own protocol can (a cookie, a Retry, DTLS's), and the
    /// ruleset counts what claims the address.
    EveryPacket,
    /// Each connection once, when its handshake has completed: at its first
    /// packet the connection tracker calls established in the direction it
    /// began, whose sender has answered the SYN-ACK that went to the address
    /// it claimed -- the entry the tracker has moved on, which it does only
    /// for a segment within its window
    /// ([`HANDSHAKE_ANSWERED_UNCOMPLETED`]), whatever that segment carries
    /// besides: the acknowledgement alone, or the request and the FIN with
    /// it, as a client of one request sends them.
    /// The tracker's entry is marked counted there ([`CONNECTION_COUNTED`]),
    /// and never counted again. Over the ceiling it is marked refused
    /// ([`CONNECTION_REFUSED`]), that packet answered with a TCP reset and
    /// every later one of the connection dropped: the reset the ruleset
    /// sends closes the tracker's entry, which it then forgets within ten
    /// seconds, where a connection whose acknowledgement were only dropped
    /// would keep an established connection's days in the table, and a
    /// client that completes handshakes past its ceiling would fill it. A
    /// ceiling's burst is sized for the most a client opens at once -- the
    /// prober's audit of the clock's key exchange, eight
    /// ([`CLOCK_KEYS`]). A forged SYN, whose SYN-ACK goes to
    /// the address's holder and is answered there with a reset, spends
    /// nothing; guessed acknowledgements in the name of an address that
    /// answers nothing spend one connection for about every 65,000 sent.
    /// Over TCP: it puts no ceiling on a transfer somebody wanted.
    CompletedConnection,
    /// Each `WireGuard` handshake, by the first word of the datagram: one
    /// begun (message type 1, three reserved zeros; the protocol's
    /// whitepaper, section 5.4.2) by a sender `WireGuard` has never answered,
    /// on what it sends; and one answered (message type 2) to a sender it
    /// has, on what `WireGuard` sends it -- which only a holder of a peer's
    /// key can make it send. No sender is without a ceiling. A `WireGuard`
    /// port is kept from the connection tracker where the internet reaches
    /// it (`filtering::is_untracked`), so no conversation could be told. Its
    /// cookie replies (message type 3, [`COOKIE_REPLIED`]) are counted apart,
    /// per address they go to; the tunnel's own data is never counted.
    HandshakeBegunOrAnswered,
    /// Each flow once, at its first packet: the pods' tunnel between a
    /// cluster's members over UDP (decision 0148), which lets each member in
    /// from its own fixed address alone. A datagram proves nothing of its
    /// sender's address, so somebody who sends in a member's name spends
    /// that member's ceiling of new flows; the tunnel between two members is
    /// one flow, which once running is never counted again.
    NewFlow,
}

/// How long the tracker keeps the entry of a handshake nobody completed, at
/// the longest, in seconds ([`crate::filtering::HANDSHAKE_SECONDS`]): two
/// minutes of a SYN no SYN-ACK answered.
pub const HANDSHAKE_UNCOMPLETED: u64 = crate::filtering::HANDSHAKE_SECONDS;

/// How long the tracker keeps the entry of a handshake the server answered
/// and nobody completed, in seconds
/// ([`crate::filtering::HANDSHAKE_ANSWERED_SECONDS`]): an entry with longer
/// to live is one a segment within the tracker's window moved on past the
/// handshake -- to an established connection's days, five minutes where
/// data waits for an acknowledgement, or a closing connection's two
/// minutes where that segment carried the FIN as well (`FIN_WAIT`).
///
/// The tracker calls a packet of the direction a connection began
/// established once the SYN-ACK went the other way, whatever it
/// acknowledges: an acknowledgement below the window it can check
/// (Linux 6.12, measured for attack-r9-1: any of the 2^31 numbers below
/// the SYN-ACK's own plus one) it passes over without a word and without
/// moving the entry on. Only one within 66,000 below that number moves the
/// entry on, so the count asks how long the entry has to live. Longer than
/// the handshake's minute, not than two: a client that sends its request
/// and its FIN with the handshake's last acknowledgement leaves the entry
/// two minutes to live, never more, and was counted by no packet of its
/// connection while the count asked for more than two (measured on the
/// limits oracle, the coordinator's condition of 2026-12-30: 25 of 25 such
/// connections to SSH answered over a burst of five).
pub const HANDSHAKE_ANSWERED_UNCOMPLETED: u64 = crate::filtering::HANDSHAKE_ANSWERED_SECONDS;

// Said in whole minutes, as `nft list ruleset` prints it back.
const _: () = assert!(HANDSHAKE_ANSWERED_UNCOMPLETED % 60 == 0);

/// How many TCP handshakes one address may begin at an opening counted by
/// its connections ([`Counting::CompletedConnection`]), a second: counted
/// at the SYN, beside the connections, as a guard of the connection table
/// and not as the opening's ceiling. The tracker keeps an entry for each
/// handshake begun until it completes, is reset, or two minutes have
/// passed ([`HANDSHAKE_UNCOMPLETED`]); at 68 a second two minutes of them
/// hold no more of the least table, 131,072 entries, than the sixteenth
/// any one client may ([`crate::filtering::threshold`] of one opening),
/// where no SYN proxy answers for the table -- with the 1,024 begun at once
/// ([`HANDSHAKES_BEGUN_AT_ONCE`]), 9,184 entries at the most, 7 % of it. A
/// handshake completed over the opening's ceiling holds its entry ten
/// seconds more, refused with a reset ([`CONNECTION_REFUSED`]). Far above
/// what anybody begins honestly: a browser opens six connections to a
/// host.
///
/// What stays (decided for attack-r9-1 on review): a SYN proves nothing of
/// its sender, so somebody who begins more than this in an address's name
/// keeps that address from beginning new connections at the opening while
/// the forging lasts -- the connections it holds are untouched, and its
/// ceiling of connections is not spent. Each SYN past the guard is counted
/// and said with its address ([`HANDSHAKE_PAST_THE_GUARD`]). The lasting
/// form answers such SYNs with the SYN proxy instead, once the kernel's
/// proxy defects reported are mended (roadmap M4.310).
pub const HANDSHAKES_BEGUN: u64 = 68;

/// How many of those one address may begin at once ([`HANDSHAKES_BEGUN`]):
/// as many as a client's new conversations through the machine
/// ([`crate::schema::firewall::AT_ONCE`]), so that a program that opens its
/// connections together is never refused one.
pub const HANDSHAKES_BEGUN_AT_ONCE: u32 = crate::schema::firewall::AT_ONCE;

/// How many handshakes the one partner of an endpoint that names one -- the
/// backup's endpoint for its hub, the DHCP failover for its partner -- may
/// begin at once: as many as the least table bears of one client, its
/// [`crate::filtering::FLOOD_SHARE`]th (8,192 of 131,072 entries). These are
/// the endpoints the SYN proxy never answers, whose one partner a forger
/// would most want silenced; a forger must begin that many in its name
/// before the partner's new connections are refused. Reckoned: with two
/// minutes at [`HANDSHAKES_BEGUN`] beside them, 16,352 entries at the most,
/// an eighth of the least table -- which the one address the endpoint
/// lets in is all that can spend there, and the rest of the table, seven
/// eighths, stays for every other client.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a share of a table whose size is a u32: a u32 holds it"
)]
pub const HANDSHAKES_BEGUN_AT_ONCE_OF_ONE_PARTNER: u32 =
    (crate::schema::firewall::CONNECTION_TABLE as u64 / crate::filtering::FLOOD_SHARE) as u32;

/// The bit of a tracker's entry the ruleset marks once it has counted the
/// connection ([`Counting::CompletedConnection`]): counted once, at its
/// first packet after the handshake -- or where the SYN proxy handed the
/// checked handshake on, there -- and never again.
pub const CONNECTION_COUNTED: u32 = 0x4000_0000;

/// The bit of a tracker's entry the ruleset marks where the connection went
/// over its sender's ceiling: that packet is answered with a reset and
/// every later one dropped, so that a connection is refused whole, never
/// half, and its entry closed.
pub const CONNECTION_REFUSED: u32 = 0x8000_0000;

/// The bit of a handshake's entry the ruleset marks where its SYN went past
/// the handshakes its address may begin ([`HANDSHAKES_BEGUN`]): counted,
/// said in the kernel's log with the address, ten a second at most, and
/// dropped -- an attack, as no client begins so many, and never a client's
/// fault. The entry of a SYN dropped is never kept, so the bit lives no
/// longer than its packet.
pub const HANDSHAKE_PAST_THE_GUARD: u32 = 0x2000_0000;

/// A connection's packet the count of [`Counting::CompletedConnection`]
/// takes: established in the direction it began, moved on by the tracker,
/// not yet counted -- as `nft list ruleset` prints it back.
fn uncounted() -> String {
    format!(
        " ct state established ct direction original ct expiration > {}m ct mark & {} == {}",
        HANDSHAKE_ANSWERED_UNCOMPLETED / 60,
        mark_bits(CONNECTION_COUNTED),
        mark_bits(0)
    )
}

/// A bit of a connection's mark as `nft list ruleset` prints a value of
/// it: `0x40000000`, `0x00000000`.
#[must_use]
pub fn mark_bits(bits: u32) -> String {
    format!("{bits:#010x}")
}

/// The handshake initiation's first word, as nftables reads the 32 bits
/// after the UDP header (`@th,64,32`): message type 1 and three reserved
/// zeros.
pub const HANDSHAKE_BEGUN: &str = "@th,64,32 0x1000000";

/// The handshake response's first word: message type 2 -- what `WireGuard`
/// answers an initiation it took with, and nothing else. Never the cookie
/// reply (type 3), which it sends to any address under load.
pub const HANDSHAKE_ANSWERED: &str = "@th,64,32 0x2000000";

/// The cookie reply's first word: message type 3 (section 5.4.7), which
/// `WireGuard` under load sends to the address an initiation claims,
/// whoever sent it. It proves nothing of who holds that address.
pub const COOKIE_REPLIED: &str = "@th,64,32 0x3000000";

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
    /// What nftables matches of a packet arriving over `family` for it to
    /// be counted, after the port, as `nft list ruleset` prints it back:
    /// nothing for every packet; for a completed connection, the family
    /// said before the mark is -- nftables would otherwise place the
    /// family's test after the mark, where the other family's packet would
    /// be marked counted and not counted -- its first established packet in
    /// the direction it began that the tracker has moved on, not yet
    /// counted, marked counted; the first 32 bits after the UDP header for a
    /// handshake begun; a flow's first packet.
    #[must_use]
    pub fn counted(self, family: Family) -> String {
        match self {
            Self::EveryPacket => String::new(),
            Self::CompletedConnection => format!(
                " meta nfproto {}{} ct mark set ct mark | {}",
                match family {
                    Family::Ipv4 => "ipv4",
                    Family::Ipv6 => "ipv6",
                },
                uncounted(),
                mark_bits(CONNECTION_COUNTED)
            ),
            Self::HandshakeBegunOrAnswered => format!(" {HANDSHAKE_BEGUN}"),
            Self::NewFlow => " ct state new".to_owned(),
        }
    }

    /// What the rule does with what goes over the ceiling, after its count:
    /// dropped; a completed connection marked refused and its packet
    /// answered with a TCP reset, so that its client stops at once and the
    /// tracker closes its entry ([`CONNECTION_REFUSED`]).
    #[must_use]
    pub fn refused(self) -> String {
        match self {
            Self::EveryPacket | Self::HandshakeBegunOrAnswered | Self::NewFlow => {
                " drop".to_owned()
            }
            Self::CompletedConnection => format!(
                " ct mark set ct mark | {} reject with tcp reset",
                mark_bits(CONNECTION_REFUSED)
            ),
        }
    }

    /// What it counts, as a person says it, after "every": `packet`,
    /// `connection, once its handshake completed`.
    #[must_use]
    pub const fn said(self) -> &'static str {
        match self {
            Self::EveryPacket => "packet",
            Self::CompletedConnection => "connection, once its handshake completed",
            Self::HandshakeBegunOrAnswered => {
                "handshake, begun by an unanswered sender or answered to an answered one"
            }
            Self::NewFlow => "flow, at its first packet",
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
            Of::ResolverOverTls => RESOLVER_OVER_TLS,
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
    counting: Counting::CompletedConnection,
    counts: "the same, over TCP",
    reason: "the resolver's own ceiling, counted by connection: a question over TCP is a \
             handshake and several packets",
    ..RESOLVER
};

/// The same over TLS (RFC 7858): a connection each, counted as
/// [`RESOLVER_OVER_TCP`]'s are. A client keeps its connection open and asks
/// every question over it (RFC 7858 section 3.4), so it makes far fewer
/// connections than questions; the handshake a new one costs is what a
/// flood would spend the resolver on.
pub const RESOLVER_OVER_TLS: Limit = Limit {
    counts: "the same, over TLS",
    reason: "the resolver's own ceiling, counted by connection: a client keeps one open and \
             asks over it, and a new one costs the resolver a handshake",
    ..RESOLVER_OVER_TCP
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
/// eager. One address is many such clients, as it is for SSH ([`SSH`]):
/// the machines of an office, the phones behind a carrier's address
/// translation, all starting at once after a power cut. SSH's numbers,
/// counted by the address as SSH's are (decision 0465); a handshake of TLS
/// each is still a cost a flood pays. The burst holds the audit of the key
/// exchange too, which opens eight one after another within a second
/// (`atomos-testd`'s TLS checker: TLS 1.3, three older versions, a refused
/// suite, a refused group and two offers of the key's group), beside the
/// clock's own exchange and a restart's -- a connection past the burst is
/// refused with a reset ([`Counting::CompletedConnection`]), never kept
/// waiting.
pub const CLOCK_KEYS: Limit = Limit {
    counts: "key exchanges for the clock from one address",
    reason: "the clients of an address many share, all starting at once, still served; each \
             exchange is a TLS handshake a flood pays for",
    ..SSH
};

/// How often one address may start an SSH connection, and how many at once.
///
/// **An address is not a person** (decision 0465): an office goes out by
/// one, a carrier puts thousands of subscribers behind one of its own, and
/// a test's machines all log in from QEMU's one. A person makes one
/// connection, or a few if they are careless with a terminal; twenty of
/// them behind one address, at the start of a day or after a line came
/// back, make twenty at once. Thirty-two at once and ten a second leave
/// that untouched -- and a password-guessing run, which cannot succeed here
/// anyway since there are no passwords, is still held far below anything
/// it could use.
///
/// The ceiling is the kernel's, spent only on what proves the address
/// ([`Counting::CompletedConnection`]). Where the SYN proxy answers, it is
/// kept once the proxy has checked the handshake (`firewall::senders`'
/// `proven` in atomos-modules); SSH is the administrators' way in, which no
/// set the machine fills itself may cut (A-8 (a)): no address is
/// remembered past the ceiling there, and each handshake past it is
/// dropped alone -- silently, the client learning it when it sends again.
/// Below the proxy's threshold, and where no proxy answers, a connection
/// past it is refused with a reset once its handshake completed, which its
/// client sees at once. So it is set where no honest address meets it, and
/// what bounds a stranger's share of the machine's unauthenticated places
/// is the server's own: `sshd`'s `MaxStartups` and `LoginGraceTime`, and
/// its penalties for an address that keeps failing. A bound per address
/// there, `PerSourceMaxStartups`, is asked of the owner (question sshd-1),
/// not set: past it `sshd` answers in the clear (decision 0465, Trades).
/// What one address may leave in the connection table at this rate, ten a
/// second for the two minutes a closed connection is kept, about 1,200
/// entries, is a hundredth of the least table, well inside the sixteenth a
/// client may hold (Q-156). The burst is said rather than left to
/// nftables' own five: the prober waits on it after an SSH audit
/// (atomos-testd's `AUDIT_REFILL`), and a test holds the two to the same
/// numbers.
pub const SSH: Limit = Limit {
    by: Source::Address,
    counting: Counting::CompletedConnection,
    rate: count(600),
    per: Interval::Minute,
    burst: count(32),
    counts: "attempts from one address",
    reason: "twenty people behind one address, starting at once, untouched; a guessing run still \
             held far below anything it could use",
};

/// How often an administrator's `atomos publish` may connect to the
/// receiver of pushed versions (decision 0098): a report every quarter of a
/// minute while it waits, and a push, never a flood -- SSH's numbers, as
/// the administrators of an office push from its one address.
pub const RECEIVER: Limit = Limit {
    counts: "connections from one client",
    reason: "a report every quarter of a minute while a push waits, never a flood",
    ..SSH
};

/// How often the backup's hub, or a machine fetching back, may connect to
/// the backup's endpoint: a pull is a connection, a dataset and a few
/// listings, never a flood. The endpoint admits one machine's address
/// alone, so no address is many people's here: a person's numbers, thirty
/// a minute and five at once.
pub const BACKUP: Limit = Limit {
    by: Source::Address,
    counting: Counting::CompletedConnection,
    rate: count(30),
    per: Interval::Minute,
    burst: count(5),
    counts: "connections from one client",
    reason: "a pull is a connection, a dataset and a few listings, from the one address the \
             endpoint admits",
};

/// How often a router pair's partner may begin a connection to this
/// member's failover (decision 0128), the one address its port admits.
///
/// The partner keeps a connection open for each of its threads that asks
/// (four), and sends a heartbeat every two seconds; while this member's Kea
/// is down -- stopped, restarted, or between renewals of its certificate --
/// each heartbeat begins a connection anew, thirty a minute, which a
/// person's ceiling of thirty a minute ([`BACKUP`]'s) would spend whole.
/// Twice that, and a burst that lets every thread's connection through
/// with its SYN sent again a few times, once this Kea is back and its
/// partner syncs with it: measured with each member's own ruleset loaded
/// (measurement 0114).
pub const FAILOVER: Limit = Limit {
    by: Source::Address,
    counting: Counting::CompletedConnection,
    rate: count(120),
    per: Interval::Minute,
    burst: count(30),
    counts: "connections from one client",
    reason: "twice the partner's heartbeats while this member's server is down, and every \
             thread's connection at once when it is back (measurement 0114)",
};

/// How many handshakes one address may have with a `WireGuard` access or a
/// link between sites, counted by the ruleset on the first word of each
/// datagram ([`Counting::HandshakeBegunOrAnswered`]) -- always, whatever the
/// device's load (Q-036: a limit per client, always). `WireGuard`'s own
/// limiter stays behind it: twenty initiations a second from one address,
/// five at once, but only once the device counts itself under load, with
/// 512 handshakes queued (Linux's `ratelimiter.c` and `receive.c`), so that
/// under ordinary load one source had no ceiling at all.
///
/// Where each count stands, and why (attack-r9-1, REQ-FIREWALL-210): a
/// datagram's source address is whatever its sender writes, so a count of
/// what arrives is spent by whoever claims the address -- a forger's storm
/// in a peer's name silenced the peer (0 handshakes of 10). A sender
/// `WireGuard` has answered, or this end dials, has shown it holds the
/// address: what `WireGuard` sends it -- a response to an initiation it
/// took, or an initiation of its own -- records the address, and from then
/// on its handshakes are counted on those answers, at this ceiling, which
/// only a holder of a peer's key can spend. A sender never answered is
/// counted on what it sends, as before: no sender is without a ceiling.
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
    counting: Counting::HandshakeBegunOrAnswered,
    rate: count(60),
    per: Interval::Second,
    burst: count(256),
    counts: "handshakes with one address",
    reason: "a hub's 256 peers behind one translated address, each trying again every five \
             seconds when the hub is back, all at once when the line returns; counted on what \
             WireGuard answers an address it has answered, so that nobody spends a peer's \
             ceiling in its name; the tunnel's own data is never counted, and WireGuard's own \
             limiter stays behind it",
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
    counting: Counting::CompletedConnection,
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
        (Of::ResolverOverTls, Protocol::Tcp),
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

/// The ports an opening of one kind is reached on over one protocol
/// ([`Of::ports`]): the one list the ruleset, the scans of every network and
/// the tables of what a machine opens read, so that a port atomos fixes is
/// said in one place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ports {
    /// Fixed by atomos: each port, with what answers there as the ruleset
    /// says it beside the port's rule -- the whole reason, or where the
    /// opening is made for one other machine, its beginning.
    Fixed(&'static [(u16, &'static str)]),
    /// Chosen by the configuration: where it is written, and which port is
    /// taken where it is not.
    Written {
        /// The field that writes it.
        at: &'static str,
        /// The port taken where the field is not written.
        unwritten: Unwritten,
    },
}

/// The port an opening the configuration chooses is reached on where its
/// field is not written ([`Ports::Written`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unwritten {
    /// This one.
    Port(u16),
    /// The one of this range, first and last, its name leads to
    /// ([`crate::project::LINK_PORTS`]).
    LedByName(u16, u16),
    /// None: the field is written for every opening.
    Never,
}

impl Ports {
    /// The ports atomos fixes, each with what answers there; none where the
    /// configuration writes them.
    #[must_use]
    pub const fn fixed(&self) -> &'static [(u16, &'static str)] {
        match *self {
            Self::Fixed(ports) => ports,
            Self::Written { .. } => &[],
        }
    }

    /// Said for the table of what a machine opens, over `protocol`: each
    /// fixed port -- with what answers there, where there are several -- or
    /// where the configuration writes the port and the one taken where it
    /// does not.
    #[must_use]
    pub fn said(&self, protocol: Protocol) -> String {
        let protocol = protocol.word();
        match self {
            Self::Fixed([(port, _)]) => format!("`{protocol}/{port}`"),
            Self::Fixed(ports) => ports
                .iter()
                .map(|(port, what)| format!("`{protocol}/{port}` ({what})"))
                .collect::<Vec<_>>()
                .join(", "),
            Self::Written { at, unwritten } => {
                let otherwise = match unwritten {
                    Unwritten::Port(port) => format!(", else {port}"),
                    Unwritten::LedByName(first, last) => {
                        format!(", else the one of {first} to {last} its name leads to")
                    }
                    Unwritten::Never => String::new(),
                };
                format!("`{protocol}/<port>`: {at}{otherwise}")
            }
        }
    }
}

/// The DHCP server's port (RFC 2131 section 4.1), on which a client's
/// broadcast reaches the machine that hands out its address.
pub const DHCP_PORT: u16 = 67;

impl Of {
    /// The ports an opening of this kind is reached on over `protocol`:
    /// the one list of them, which [`openings`] opens and the tables of
    /// what a machine opens say ([`declared_markdown`], [`table_markdown`]).
    #[must_use]
    pub const fn ports(&self, protocol: Protocol) -> Ports {
        match (self, protocol) {
            (Self::Resolver, _) => {
                Ports::Fixed(&[(atomos_dns::PORT, "the resolver this machine runs")])
            }
            (Self::ResolverOverTcp, _) => Ports::Fixed(&[(
                atomos_dns::PORT,
                "the same, for an answer too long for one packet",
            )]),
            (Self::ResolverOverTls, _) => Ports::Fixed(&[(
                atomos_dns::TLS_PORT,
                "the same over TLS, which the project's machines ask it by",
            )]),
            (Self::Dhcp, _) => Ports::Fixed(&[(DHCP_PORT, "the addresses this machine hands out")]),
            (Self::Clock, _) => {
                Ports::Fixed(&[(crate::schema::time::NTP, "the clock this machine keeps")])
            }
            (Self::ClockKeys, _) => Ports::Fixed(&[(
                crate::schema::time::NTS_KE,
                "the keys of the clock this machine keeps, over NTS",
            )]),
            (Self::Ssh, _) => Ports::Fixed(&[(SSH_PORT, "ssh, which this file asked for")]),
            (Self::Receiver, _) => Ports::Fixed(&[(
                RECEIVE_PORT,
                "the versions an administrator pushes, over mutual TLS",
            )]),
            (Self::Backup(_), _) => {
                Ports::Fixed(&[(crate::schema::backup::PORT, "the backup's endpoint")])
            }
            (Self::Failover(_), _) => {
                Ports::Fixed(&[(crate::project::FAILOVER_PORT, "DHCP failover")])
            }
            (Self::WireGuard(_), _) => Ports::Written {
                at: "the access's `port`",
                unwritten: Unwritten::Port(crate::schema::wireguard::DEFAULT_PORT),
            },
            (Self::Link(_), _) => Ports::Written {
                at: "the link's `port`",
                unwritten: Unwritten::LedByName(
                    *crate::project::LINK_PORTS.start(),
                    *crate::project::LINK_PORTS.end(),
                ),
            },
            (Self::Service(_), _) => Ports::Written {
                at: "each of the service's `speaks`",
                unwritten: Unwritten::Never,
            },
            (Self::Reflector, _) => Ports::Fixed(&[
                (atomos_mdns::browse::PORT, "the reflector's multicast DNS"),
                (SSDP_PORT, "the reflector's SSDP"),
                (
                    REFLECTOR_SEARCH_PORT,
                    "the answers to the SSDP searches the reflector sends",
                ),
            ]),
            (Self::Cluster(_), Protocol::Tcp) => Ports::Fixed(&[
                (crate::project::API_PORT, "the API server"),
                (crate::project::ETCD_CLIENT_PORT, "etcd's clients"),
                (crate::project::ETCD_PEER_PORT, "etcd's peers"),
                (crate::project::KUBELET_PORT, "the kubelet"),
            ]),
            (Self::Cluster(_), Protocol::Udp) => {
                Ports::Fixed(&[(crate::project::POD_TUNNEL_PORT, "the pods' tunnel")])
            }
        }
    }

    /// Which networks an opening of this kind is made on, and from whom,
    /// as [`openings`] decides it, for the table of what a machine opens.
    #[must_use]
    pub const fn reached_from(&self) -> &'static str {
        match self {
            Self::Resolver
            | Self::ResolverOverTcp
            | Self::ResolverOverTls
            | Self::Clock
            | Self::ClockKeys => "each `provider` network",
            Self::Dhcp => "each `provider` network with a `dhcp` range",
            Self::Ssh => "each network in `ssh.reachable_from`",
            Self::Receiver => {
                "each network `updates.reachable_from` names or derives, where the machine \
                 receives pushed versions"
            }
            Self::Backup(_) => {
                "the network of its hub, or of each machine it holds backups of, **from that \
                 one address alone**"
            }
            Self::Failover(_) => {
                "each network a router pair hands addresses out on, **from the partner's own \
                 address there alone**"
            }
            Self::WireGuard(_) | Self::Link(_) => "each network the internet reaches into",
            Self::Service(_) => "each network in its entry's `services.reachable_from`",
            Self::Reflector => {
                "each network of a reflected pair; the search port on each one whose \
                 announcements are reflected"
            }
            Self::Cluster(_) => {
                "the cluster's network, **from each other member's own address alone**"
            }
        }
    }

    /// What an opening of this kind is for, as a person names it, over
    /// `protocol`.
    #[must_use]
    pub const fn named(&self, protocol: Protocol) -> &'static str {
        match (self, protocol) {
            (Self::Resolver, _) => "DNS, the resolver",
            (Self::ResolverOverTcp, _) => "DNS over TCP",
            (Self::ResolverOverTls, _) => "DNS over TLS",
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
            Self::Resolver | Self::ResolverOverTcp | Self::ResolverOverTls => "resolver".to_owned(),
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
            | Self::ResolverOverTls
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
            | Self::ResolverOverTls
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
/// of its ports (decision 0148), the one address each admits.
///
/// etcd's peers and the API servers keep their connections open; what
/// begins many at once is a member that started again, whose kubelet,
/// controllers and watches connect anew together -- a few dozen. Ten a
/// second, and two hundred at once, lets that through many times over and
/// still holds a member that was taken over to a rate no flood is.
pub const CLUSTER_OVER_TCP: Limit = Limit {
    by: Source::Address,
    counting: Counting::CompletedConnection,
    rate: count(600),
    per: Interval::Minute,
    burst: count(200),
    counts: "connections from one member",
    reason: "a member that started again connects anew at once many times over, and one taken \
             over is held to a rate no flood is",
};

/// The same for the pods' tunnel, over UDP: each flow a member starts,
/// counted at its first packet ([`Counting::NewFlow`]).
pub const CLUSTER_OVER_UDP: Limit = Limit {
    counting: Counting::NewFlow,
    counts: "flows started from one member",
    ..CLUSTER_OVER_TCP
};

/// One row of the tables of what a machine opens ([`table`]): one kind of
/// opening over one protocol, or the echo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// What it is for, as a person names it ([`Of::named`]).
    pub named: &'static str,
    /// Its ports, as [`Ports::said`] says them.
    pub ports: String,
    /// Which networks it is made on, and from whom ([`Of::reached_from`]).
    pub from: &'static str,
    /// How much of it one source may have.
    pub limit: Limit,
}

impl Row {
    /// What counts as one source of its limit, and what is counted.
    #[must_use]
    pub fn counted(&self) -> String {
        match self.limit.by {
            Source::Hardware => "hardware address, every request".to_owned(),
            Source::Address => format!("address, every {}", self.limit.counting.said()),
        }
    }
}

/// Everything a machine can open, in the order the manual and the
/// firewall's page list it: one row for each kind of opening ([`kinds`]),
/// its ports, where it is made and its limit, and the echo.
#[must_use]
pub fn table() -> Vec<Row> {
    kinds()
        .iter()
        .map(|(of, protocol)| Row {
            named: of.named(*protocol),
            ports: of.ports(*protocol).said(*protocol),
            from: of.reached_from(),
            limit: Limit::of(of, *protocol),
        })
        .chain([Row {
            named: "Echo (ping)",
            ports: "ICMP and ICMPv6 echo requests".to_owned(),
            from: "each `provider` network",
            limit: ECHO,
        }])
        .collect()
}

/// [`table`] as the manual's Markdown table of limits: what is guarded, on
/// which ports, what counts as one source, the ceiling and why.
#[must_use]
pub fn table_markdown() -> String {
    let mut out = String::from(
        "| Service | Ports | Counted per | Ceiling per source | Why this number |\n\
         | --- | --- | --- | --- | --- |\n",
    );
    for row in table() {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} |",
            row.named,
            row.ports,
            row.counted(),
            row.limit.said(),
            row.limit.reason
        );
    }
    out
}

/// [`table`] as the firewall's page says what a machine opens, under
/// "Declared ports": each opening, its ports, where it is made and from
/// whom, and its ceiling.
#[must_use]
pub fn declared_markdown() -> String {
    let mut out = String::from(
        "| Opening | Ports | From | Ceiling per source | Counted per |\n\
         | --- | --- | --- | --- | --- |\n",
    );
    for row in table() {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} |",
            row.named,
            row.ports,
            row.from,
            row.limit.said(),
            row.counted()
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
/// resolver, on port 53 and over TLS, its addresses where it hands them
/// out, its clock.
fn served(config: &Config) -> Vec<Opening> {
    let mut out = Vec::new();
    for network in &config.networks {
        let served = network.served();
        for (service, of, protocol) in [
            (Served::Dns, Of::Resolver, Protocol::Udp),
            (Served::Dns, Of::ResolverOverTcp, Protocol::Tcp),
            // DNS over TLS beside it, under the name the internal CA
            // vouches for there, which the project's machines ask it by
            // (Q-634, Q-263, Q-278).
            (Served::Dns, Of::ResolverOverTls, Protocol::Tcp),
            (Served::Dhcp, Of::Dhcp, Protocol::Udp),
            (Served::Ntp, Of::Clock, Protocol::Udp),
            // NTS beside it: a machine that serves a network has the
            // domain the internal CA vouches for (Q-263, Q-278).
            (Served::Ntp, Of::ClockKeys, Protocol::Tcp),
        ] {
            if !served.contains(&service) {
                continue;
            }
            out.extend(on_fixed_ports(
                (&network.name.value, protocol),
                &of,
                str::to_owned,
                &Origin::placed("networks.role", &network.role),
            ));
        }
    }
    out
}

/// The openings of `of` over `protocol` from the network `from`, one on each
/// port atomos fixes for it ([`Of::ports`]), each for the reason `because`
/// makes of what answers there: the one way such a port is opened.
fn on_fixed_ports(
    (from, protocol): (&str, Protocol),
    of: &Of,
    because: impl Fn(&str) -> String,
    origin: &Origin,
) -> Vec<Opening> {
    of.ports(protocol)
        .fixed()
        .iter()
        .map(|(port, what)| {
            Opening::new(
                (from.to_owned(), protocol, *port),
                because(what),
                of.clone(),
                origin.clone(),
            )
        })
        .collect()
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

/// The interfaces the receiver of pushed versions listens on, and no other
/// (roadmap M9.61): every interface of each network [`Config::pushed_from`]
/// names ([`Config::interfaces`]), each once, in their order -- the wire's,
/// and the tunnel beside it where an access joins the network. None where no
/// receiver runs. Never an interface the machine has besides: a network a
/// person joins -- a cafe's, a hotel's -- is on no interface of a network
/// the project names, as the atomos Network Manager admits no person's
/// profile on a link the plan declares (roadmap M21.31, T0's admission),
/// so the receiver is not listening there, whatever the firewall says.
/// One list for the receiver's sockets and the claim that holds them to
/// it.
#[must_use]
pub fn received_on(config: &Config) -> Vec<String> {
    let mut seen = std::collections::BTreeSet::new();
    pushed_from(config)
        .into_iter()
        .flat_map(|network| config.interfaces(&network.value))
        .map(|interface| interface.name)
        .filter(|name| seen.insert(name.clone()))
        .collect()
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
            out.extend(on_fixed_ports(
                (&network.value, Protocol::Tcp),
                &Of::Ssh,
                str::to_owned,
                &Origin::placed("ssh.reachable_from", network),
            ));
        }
    }

    // The receiver of pushed versions, on each network that reaches it.
    for network in pushed_from(config) {
        out.extend(on_fixed_ports(
            (&network.value, Protocol::Tcp),
            &Of::Receiver,
            str::to_owned,
            &Origin::placed("updates.reachable_from", network),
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
            out.extend(on_fixed_ports(
                (&shared.network, Protocol::Tcp),
                &Of::Failover(shared.partner.clone()),
                |what| format!("{what}, for {} at {} alone", pair.partner, shared.partner),
                &Origin::in_the_project("machines.instances", Some(pair.entered)),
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
                Origin::in_the_project("links.name", Some(link.entered)),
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
            let site = Origin::in_the_project("machines.site", Some(backup.entered));
            (hub.network.clone(), hub.address.clone(), site)
        })
        .chain(backup.holding.iter().flat_map(|holding| {
            holding.sources.iter().map(|source| {
                let holds = Origin::at("pools.holds", holding.at);
                (source.network.clone(), source.address.clone(), holds)
            })
        }))
        .flat_map(|(network, address, origin)| {
            on_fixed_ports(
                (&network, Protocol::Tcp),
                &Of::Backup(address.clone()),
                |what| format!("{what}, for {address} alone"),
                &origin,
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
        // The search port only where the reflector searches, on a network
        // whose announcements it reflects.
        let searched = pairs.iter().any(|pair| pair.announcer == network.name);
        out.extend(
            on_fixed_ports(
                (&network.name, Protocol::Udp),
                &Of::Reflector,
                str::to_owned,
                &Origin::at("networks.name", network.entered),
            )
            .into_iter()
            .filter(|opening| searched || opening.port != REFLECTOR_SEARCH_PORT),
        );
    }
    out
}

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
            for protocol in [Protocol::Tcp, Protocol::Udp] {
                out.extend(on_fixed_ports(
                    (&cluster.network, protocol),
                    &Of::Cluster(member.address.clone()),
                    |what| {
                        format!(
                            "{what} of the cluster {}, for {} at {} alone",
                            cluster.name, member.name, member.address
                        )
                    },
                    &Origin::in_the_project("sites.cluster", Some(cluster.entered)),
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Counting, Limit, Of, Ports, Protocol, Unwritten, carried, declared_markdown, kinds, table,
        table_markdown,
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
            Of::ResolverOverTls => 2,
            Of::Dhcp => 3,
            Of::Clock => 4,
            Of::ClockKeys => 5,
            Of::Ssh => 6,
            Of::Receiver => 7,
            Of::WireGuard(_) => 8,
            Of::Link(_) => 9,
            Of::Service(_) => 10,
            Of::Backup(_) => 11,
            Of::Failover(_) => 12,
            Of::Reflector => 13,
            Of::Cluster(_) => 14,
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
        // the receiver and the failover; none in DNS, RFC 1035, nor over
        // TLS, its server sending no CertificateRequest, RFC 8446 section
        // 4.3.2, DHCP, RFC 2131, NTP, RFC 5905, or NTS's key exchange,
        // which proves the server alone, RFC 8915 section 4; and not on
        // every path of a cluster's API port, where k3s's supervisor serves
        // `/ping` and `/cacerts` to a client with no certificate).
        let expected = [
            ("resolver", Some(false)),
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

    #[test]
    fn a_limit_is_counted_per_source_and_said_as_nftables_and_a_person_say_it() {
        // Verifies: STD-SEC-53
        // Class: C.
        // Technique: boundary values of
        // the bucket (oracle: nftables' grammar for `limit rate over`,
        // nft(8)).
        let ssh = Limit::of(&Of::Ssh, Protocol::Tcp);
        assert_eq!(ssh.nft(), "600/minute burst 32 packets");
        assert_eq!(ssh.said(), "600 a minute, 32 at once");
        let resolver = Limit::of(&Of::Resolver, Protocol::Udp);
        assert_eq!(resolver.nft(), "200/second burst 100 packets");
        assert_eq!(super::Interval::Minute.seconds(), 60);
        assert_eq!(super::Interval::Second.seconds(), 1);
        // A tunnel's handshakes are counted by what they carry, nothing
        // else is.
        for (of, protocol) in kinds() {
            let limit = Limit::of(&of, protocol);
            assert_eq!(
                limit.counting == Counting::HandshakeBegunOrAnswered,
                matches!(of, Of::WireGuard(_) | Of::Link(_)),
                "{of:?}"
            );
            assert!(
                !limit.counts.is_empty() && !limit.reason.is_empty(),
                "{of:?}"
            );
            // And every connection is counted once its handshake completed,
            // never at the SYN anybody may send in another's name
            // (attack-r9-1); the pods' tunnel by its flows.
            assert_eq!(
                limit.counting == Counting::CompletedConnection,
                protocol == Protocol::Tcp,
                "{of:?}"
            );
            assert_eq!(
                limit.counting == Counting::NewFlow,
                matches!(of, Of::Cluster(_)) && protocol == Protocol::Udp,
                "{of:?}"
            );
        }
    }

    #[test]
    fn each_counting_is_written_as_nft_prints_it_back() {
        // Verifies: STD-SEC-53, REQ-FIREWALL-210, REQ-FIREWALL-223
        // Class: C.
        // attack-r9-1: a sender's ceiling spent only by what its address
        // proved. Technique: equivalence classes, each counting over each
        // family (oracle: `nft list ruleset` of nftables 1.1.3, which
        // prints a mark's value in eight hexadecimal digits and keeps a
        // family said before a statement).
        use super::Family;
        assert_eq!(Counting::EveryPacket.counted(Family::Ipv4), "");
        assert_eq!(Counting::EveryPacket.refused(), " drop");
        assert_eq!(
            Counting::CompletedConnection.counted(Family::Ipv4),
            " meta nfproto ipv4 ct state established ct direction original ct expiration > 1m ct \
             mark & 0x40000000 == 0x00000000 ct mark set ct mark | 0x40000000"
        );
        assert!(
            Counting::CompletedConnection
                .counted(Family::Ipv6)
                .starts_with(" meta nfproto ipv6 ct state established")
        );
        // Refused whole over the ceiling: a reset, which closes the
        // tracker's entry, never a drop that leaves it established.
        assert_eq!(
            Counting::CompletedConnection.refused(),
            " ct mark set ct mark | 0x80000000 reject with tcp reset"
        );
        assert_eq!(
            Counting::HandshakeBegunOrAnswered.counted(Family::Ipv6),
            " @th,64,32 0x1000000"
        );
        assert_eq!(Counting::HandshakeBegunOrAnswered.refused(), " drop");
        assert_eq!(Counting::NewFlow.counted(Family::Ipv4), " ct state new");
        assert_eq!(Counting::NewFlow.refused(), " drop");
        // The handshakes one address may begin, a guard of the table: the
        // SYN proxy's threshold of one opening of the least table.
        assert_eq!(
            super::HANDSHAKES_BEGUN,
            crate::filtering::threshold(131_072, 1)
        );
        assert_eq!(super::mark_bits(0), "0x00000000");
        let bits = [
            super::CONNECTION_COUNTED,
            super::CONNECTION_REFUSED,
            super::HANDSHAKE_PAST_THE_GUARD,
        ];
        assert_eq!(
            bits.iter().fold(0, |all, bit| all | bit).count_ones(),
            3,
            "three bits of their own"
        );
    }

    #[test]
    fn a_partner_named_alone_may_begin_as_many_handshakes_as_the_table_bears_of_one_client() {
        // Verifies: REQ-FIREWALL-223
        // Class: C.
        // attack-r9-1, review 1 decision 1 (ii): the backup's endpoint and
        // the DHCP failover name one partner, whom the SYN proxy never
        // answers for; their guard is the least table's share of one
        // client, every other opening's a client's conversations.
        // Technique: equivalence classes of what an opening is for (oracle:
        // 131,072 entries over sixteen).
        let opening = |of: Of| super::Opening {
            from: "lab".to_owned(),
            protocol: Protocol::Tcp,
            port: 22,
            because: String::new(),
            of,
            limit: super::SSH,
            origin: crate::expectations::Origin::defaulted("ssh"),
        };
        assert_eq!(opening(Of::Ssh).handshakes_begun_at_once(), 1_024);
        assert_eq!(opening(Of::ClockKeys).handshakes_begun_at_once(), 1_024);
        assert_eq!(super::HANDSHAKES_BEGUN_AT_ONCE_OF_ONE_PARTNER, 8_192);
        for of in [
            Of::Backup("hub".to_owned()),
            Of::Failover("partner".to_owned()),
        ] {
            let partnered = opening(of);
            assert_eq!(partnered.handshakes_begun_at_once(), 8_192);
        }
        // Reckoned as the docs say it: what one address's handshakes begun
        // hold of the least table at the most, at once and two minutes of
        // the rate beside them.
        let held = |at_once: u32| {
            u64::from(at_once) + super::HANDSHAKES_BEGUN * super::HANDSHAKE_UNCOMPLETED
        };
        let table = u64::from(crate::schema::firewall::CONNECTION_TABLE);
        assert_eq!(held(super::HANDSHAKES_BEGUN_AT_ONCE), 9_184);
        assert!(held(super::HANDSHAKES_BEGUN_AT_ONCE) * 100 < table * 7 + table / 100);
        assert_eq!(held(super::HANDSHAKES_BEGUN_AT_ONCE_OF_ONE_PARTNER), 16_352);
        assert!(held(super::HANDSHAKES_BEGUN_AT_ONCE_OF_ONE_PARTNER) * 8 <= table);
    }

    #[test]
    fn the_manual_s_table_says_each_limit_by_what_keeps_and_counts_it() {
        // Verifies: STD-SEC-53
        // Class: C.
        // Each limit documented with its
        // reason (§12). Technique: one row per kind and the echo, and a
        // partition of the ways a source is counted -- hardware address,
        // completed connection, packet, WireGuard's own (oracle: each protocol's
        // unit of a request: RFC 2131's client before its address, TCP's
        // handshake, NTP's datagram).
        let table = table_markdown();
        let rows: Vec<&str> = table.lines().collect();
        assert_eq!(rows.len(), 2 + kinds().len() + 1, "{table}");
        assert!(
            rows[0].starts_with("| Service | Ports | Counted per |"),
            "{table}"
        );
        for (service, counted) in [
            ("| DHCP |", "| hardware address, every request |"),
            (
                "| SSH |",
                "| address, every connection, once its handshake completed |",
            ),
            ("| NTP, the clock |", "| address, every packet |"),
            (
                "| WireGuard access |",
                "| address, every handshake, begun by an unanswered sender or answered to an \
                 answered one |",
            ),
        ] {
            let row = rows
                .iter()
                .find(|row| row.starts_with(service))
                .copied()
                .unwrap_or_default();
            assert!(row.contains(counted), "{service}: {row}\n{table}");
        }
    }

    #[test]
    fn each_kind_s_fixed_ports_are_the_ones_its_protocol_is_reached_on() {
        // Verifies: REQ-FIREWALL-15
        // Class: C.
        // Technique: exhaustive, over the kinds (oracle: each protocol's
        // own registration -- DNS 53 (RFC 1035 section 4.2),
        // DHCP's server 67 (RFC 2131 section 4.1), NTP 123 (RFC 5905), NTS's
        // key exchange 4460 (RFC 8915), SSH 22 (RFC 4253), multicast DNS 5353
        // (RFC 6762), SSDP 1900 (UDA 2.0) -- and atomos's own: the receiver's
        // 7443 (decision 0098), the backup's 2022, Kea's failover 8001, k3s's
        // 6443, 2379, 2380 and 10250 and flannel's 51820, the reflector's
        // 61900 above Linux's ephemeral range).
        let fixed = |of: &Of, protocol| -> Vec<u16> {
            of.ports(protocol)
                .fixed()
                .iter()
                .map(|(port, _)| *port)
                .collect()
        };
        let none = String::new;
        let listed = [
            (Of::Resolver, Protocol::Udp, vec![53]),
            (Of::ResolverOverTcp, Protocol::Tcp, vec![53]),
            (Of::ResolverOverTls, Protocol::Tcp, vec![853]),
            (Of::Dhcp, Protocol::Udp, vec![67]),
            (Of::Clock, Protocol::Udp, vec![123]),
            (Of::ClockKeys, Protocol::Tcp, vec![4460]),
            (Of::Ssh, Protocol::Tcp, vec![22]),
            (Of::Receiver, Protocol::Tcp, vec![7443]),
            (Of::Backup(none()), Protocol::Tcp, vec![2022]),
            (Of::Failover(none()), Protocol::Tcp, vec![8001]),
            (Of::WireGuard(none()), Protocol::Udp, vec![]),
            (Of::Link(none()), Protocol::Udp, vec![]),
            (Of::Service(none()), Protocol::Tcp, vec![]),
            (Of::Service(none()), Protocol::Udp, vec![]),
            (Of::Reflector, Protocol::Udp, vec![5353, 1900, 61_900]),
            (
                Of::Cluster(none()),
                Protocol::Tcp,
                vec![6443, 2379, 2380, 10_250],
            ),
            (Of::Cluster(none()), Protocol::Udp, vec![51_820]),
        ];
        // Every kind over each of its protocols, each once, in `kinds`'s
        // order.
        assert_eq!(
            listed
                .iter()
                .map(|(of, protocol, _)| (of.clone(), *protocol))
                .collect::<Vec<_>>(),
            kinds()
        );
        for (of, protocol, ports) in listed {
            assert_eq!(fixed(&of, protocol), ports, "{of:?} over {protocol:?}");
        }
    }

    #[test]
    fn a_kind_s_ports_are_said_as_fixed_one_or_several_or_by_the_field_that_writes_them() {
        // Verifies: REQ-MODULE-7
        // Class: C.
        // Technique: partition -- one fixed port, several, a written port
        // with WireGuard's own beside it, one led by a link's name, one
        // written for every service (oracle: the protocol's word and port
        // as nft(8) writes them, `udp/53`).
        let none = String::new;
        assert_eq!(
            Of::Resolver.ports(Protocol::Udp).said(Protocol::Udp),
            "`udp/53`"
        );
        assert_eq!(
            Of::Reflector.ports(Protocol::Udp).said(Protocol::Udp),
            "`udp/5353` (the reflector's multicast DNS), `udp/1900` (the reflector's SSDP), \
             `udp/61900` (the answers to the SSDP searches the reflector sends)"
        );
        assert_eq!(
            Of::WireGuard(none()).ports(Protocol::Udp),
            Ports::Written {
                at: "the access's `port`",
                unwritten: Unwritten::Port(51_820)
            }
        );
        assert_eq!(
            Of::WireGuard(none())
                .ports(Protocol::Udp)
                .said(Protocol::Udp),
            "`udp/<port>`: the access's `port`, else 51820"
        );
        assert_eq!(
            Of::Link(none()).ports(Protocol::Udp).said(Protocol::Udp),
            "`udp/<port>`: the link's `port`, else the one of 62000 to 65535 its name leads to"
        );
        assert_eq!(
            Of::Service(none()).ports(Protocol::Tcp).said(Protocol::Tcp),
            "`tcp/<port>`: each of the service's `speaks`"
        );
    }

    #[test]
    fn the_firewall_s_table_names_every_opening_with_its_ports_and_where_it_is_made() {
        // Verifies: REQ-MODULE-7
        // Class: C.
        // Technique: exhaustive, a row for each kind and the echo, each of
        // five cells (oracle: the receiver's, the backup's and the cluster's
        // ports, which a table written by hand had left out).
        let table = declared_markdown();
        let rows: Vec<&str> = table.lines().collect();
        assert_eq!(rows.len(), 2 + kinds().len() + 1, "{table}");
        assert!(rows[0].starts_with("| Opening | Ports | From |"), "{table}");
        for row in &rows {
            assert_eq!(row.matches(" | ").count(), 4, "{row}");
        }
        for wanted in ["`tcp/7443`", "`tcp/2022`", "`tcp/6443` (the API server)"] {
            assert!(table.contains(wanted), "{wanted}\n{table}");
        }
    }
}
