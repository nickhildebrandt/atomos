// SPDX-License-Identifier: Apache-2.0

//! The ruleset as data: tables, their sets, limits, counters, timeout
//! policies and chains, and each rule as the terms nftables evaluates in
//! order -- the one value the `firewall` module builds, the proof
//! evaluates and `atomos-firewall` loads into the kernel (decision 0309 as
//! amended 2026-12-30, roadmap M21.57).
//!
//! The data is the subset of nftables' language the `firewall` module
//! writes, and no more, each part whole: what the kernel is to be given --
//! a limit's rate and burst, a log's prefix and level, the SYN proxy's
//! options, a set's size and timeouts -- as well as what the evaluation
//! models, which reads only the parts a packet's fate turns on
//! ([`crate::evaluation`]). A value is held as the evaluation needs it --
//! an interface by its name, in a comparison and in a set of interfaces
//! alike, everything else as the closed intervals of numbers it covers (an
//! address as its integer, a protocol, a state or an ICMP type as the
//! number nftables gives it).
//!
//! **What a person is shown** is the value written in nftables' language
//! ([`shown`]), with the comments that say why each part is there: the
//! text a person reads, which `nft --check` takes as it is (the tests'
//! oracle), and whose lines a refutation names. No program of atomos's
//! reads it back: the value travels as itself ([`serde`]), and the reader
//! of the text is the tests' alone (feature `text`).

pub mod make;
#[cfg(feature = "text")]
mod reading;
pub mod shown;
#[cfg(feature = "text")]
mod tokens;

use serde::{Deserialize, Serialize};

#[cfg(feature = "text")]
pub use reading::{Error, elements, read};

/// What atomos loads: its tables, the whole of what it holds in the
/// kernel. Another's table -- k3s's, the kernel's own -- is not atomos's to
/// replace and is no part of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ruleset {
    /// The tables, in the order the text shows them.
    pub tables: Vec<Table>,
}

/// One table of the `inet` family, the one family atomos writes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Table {
    /// Its name.
    pub name: String,
    /// The line it is shown at.
    #[serde(skip)]
    pub line: usize,
    /// Its named sets.
    pub sets: Vec<Set>,
    /// Its named limits.
    pub limits: Vec<Limit>,
    /// Its named counters.
    pub counters: Vec<Counter>,
    /// Its connection-tracking timeout policies.
    pub timeouts: Vec<Timeout>,
    /// Its chains, in the order it declares them.
    pub chains: Vec<Chain>,
}

impl Table {
    /// Whether the table declares something of `name` -- a set, a limit,
    /// a counter or a timeout policy: they share the names of one table.
    #[must_use]
    pub fn declares(&self, name: &str) -> bool {
        self.sets.iter().any(|set| set.name == name)
            || self.limits.iter().any(|limit| limit.name == name)
            || self.counters.iter().any(|counter| counter.name == name)
            || self.timeouts.iter().any(|timeout| timeout.name == name)
    }
}

/// A named set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Set {
    /// Its name.
    pub name: String,
    /// The line it is shown at.
    #[serde(skip)]
    pub line: usize,
    /// Why it is there, as the text shows it above it.
    pub comment: Option<String>,
    /// What its elements are.
    pub key: Key,
    /// Whether it is declared `flags constant`: the kernel then lets no
    /// element be added or taken away while a rule refers to it, so that
    /// what the ruleset gives it is all it ever holds. Any other set some
    /// program may fill at run time.
    pub constant: bool,
    /// Whether its elements are intervals, `flags interval`: prefixes and
    /// ranges of addresses.
    pub interval: bool,
    /// Whether a rule adds to it as packets pass, `flags dynamic`.
    pub dynamic: bool,
    /// How long an element added without a timeout of its own stays, in
    /// milliseconds, `timeout`: none for for ever (and `flags timeout` with
    /// it).
    pub timeout: Option<u32>,
    /// How often the kernel sweeps its expired elements, in milliseconds,
    /// `gc-interval`; none for the kernel's choice.
    pub sweep: Option<u32>,
    /// The most elements it holds, `size`; none for the kernel's choice.
    pub size: Option<u32>,
    /// Its elements, where the ruleset gives them: interfaces' names for a
    /// set of [`Key::Interface`], each the closed interval of the key's
    /// numbers it covers for any other. `None` for a set declared without
    /// them.
    pub elements: Option<Values>,
}

/// What a set's elements are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Key {
    /// IPv4 addresses, `ipv4_addr`.
    Ipv4,
    /// IPv6 addresses, `ipv6_addr`.
    Ipv6,
    /// Hardware addresses, `ether_addr`.
    Ether,
    /// Interfaces' names, `ifname`: an interface's name in it is that
    /// interface, as it is in a comparison (decision 0309 as amended for
    /// the interfaces' sets).
    Interface,
    /// An IPv4 address and a port together, `ipv4_addr . inet_service`:
    /// what a rule writes as packets pass and looks up, never given
    /// elements.
    Ipv4AndPort,
    /// An IPv6 address and a port together, `ipv6_addr . inet_service`.
    Ipv6AndPort,
}

impl Key {
    /// The type nftables declares a set of it by.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Ipv4 => "ipv4_addr",
            Self::Ipv6 => "ipv6_addr",
            Self::Ether => "ether_addr",
            Self::Interface => "ifname",
            Self::Ipv4AndPort => "ipv4_addr . inet_service",
            Self::Ipv6AndPort => "ipv6_addr . inet_service",
        }
    }
}

/// A named limit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limit {
    /// Its name.
    pub name: String,
    /// The line it is shown at.
    #[serde(skip)]
    pub line: usize,
    /// Why it is there, as the text shows it above it.
    pub comment: Option<String>,
    /// Its rate: whether it matches what goes over it (`rate over`) or
    /// what stays within it -- all the evaluation reads of it -- and how
    /// much that is.
    pub rate: Rate,
    /// Where its rate is the SYN proxy's threshold of the connection table
    /// the machine runs with: its [`Rate::count`] is then the least
    /// table's, which the build knows, and the loader puts in its place the
    /// threshold of the table in force ([`threshold`]).
    pub sized: Option<Sized>,
}

/// A limit whose rate is the SYN proxy's threshold of the connection table
/// in force, shared by the ports it answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sized {
    /// How many ports share the table's flood share.
    pub openings: usize,
}

/// What part of the connection table a flood of forged SYNs may hold below
/// every threshold of the SYN proxy, every port together: a sixteenth
/// (measurement 0097).
pub const FLOOD_SHARE: u64 = 16;

/// How long the tracker keeps the entry of a handshake nobody completes, at
/// the longest, in seconds (measurement 0097).
pub const HANDSHAKE_SECONDS: u64 = 120;

/// The rate of SYNs a second above which the SYN proxy answers those of one
/// of `openings` ports, on a connection table of `entries`: what keeps the
/// entries a flood below every threshold leaves, for
/// [`HANDSHAKE_SECONDS`] each, under the table's [`FLOOD_SHARE`]th -- 68
/// for one port on the least table of 131,072 entries, half that for two,
/// 349 for one on a router of 4 GiB -- and never less than one. A client of
/// a port under no flood keeps every option it offered; one above it loses
/// its window scale and SACK where it sends no timestamp, as the cookie has
/// nowhere else to keep them. The one place this is worked out: the build
/// for the least table, the loader for the table in force
/// ([`Sized`]).
#[must_use]
pub fn threshold(entries: u64, openings: usize) -> u64 {
    let openings = u64::try_from(openings.max(1)).unwrap_or(u64::MAX);
    (entries / FLOOD_SHARE / HANDSHAKE_SECONDS / openings).max(1)
}

/// A rate of packets or bytes, as a limit counts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rate {
    /// Whether the limit matches what goes over the rate (`rate over`),
    /// rather than what stays within it.
    pub over: bool,
    /// How many.
    pub count: u64,
    /// Of what.
    pub unit: Unit,
    /// In what time.
    pub per: Per,
    /// How many of the unit may come at once above the rate before it
    /// bites, `burst`; none for the kernel's five packets, or none of
    /// bytes.
    pub burst: Option<u32>,
}

/// What a rate counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Unit {
    /// Packets (Q-036: what a rate without a unit counts).
    Packets,
    /// Bytes.
    Bytes,
}

/// The time a rate counts over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Per {
    /// A second.
    Second,
    /// A minute.
    Minute,
    /// An hour.
    Hour,
    /// A day.
    Day,
}

impl Per {
    /// Its word in nftables' language.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Second => "second",
            Self::Minute => "minute",
            Self::Hour => "hour",
            Self::Day => "day",
        }
    }
}

/// A named counter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Counter {
    /// Its name.
    pub name: String,
    /// The line it is shown at.
    #[serde(skip)]
    pub line: usize,
    /// What it counts, as the text shows it above it.
    pub comment: Option<String>,
}

/// A connection-tracking timeout policy, named, which a rule sets a
/// connection's timeouts to (`ct timeout set`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Timeout {
    /// Its name.
    pub name: String,
    /// The line it is shown at.
    #[serde(skip)]
    pub line: usize,
    /// Why it is there, as the text shows it above it.
    pub comment: Option<String>,
    /// The transport protocol whose connections it times.
    pub protocol: TimedProtocol,
    /// How long a connection in each state it names stays idle before the
    /// tracker forgets it, in seconds; every other state keeps the
    /// kernel's.
    pub policy: Vec<(TimedState, u32)>,
}

/// The transport protocol a timeout policy times, over IPv4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TimedProtocol {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

impl TimedProtocol {
    /// Its word in nftables' language.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// A state of a connection a timeout policy names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TimedState {
    /// A TCP connection both ends have set up, `established`.
    Established,
    /// A UDP flow that has had no answer yet, `unreplied`.
    Unreplied,
    /// A UDP flow that has had one, `replied`.
    Replied,
}

impl TimedState {
    /// Its word in nftables' language.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Established => "established",
            Self::Unreplied => "unreplied",
            Self::Replied => "replied",
        }
    }

    /// The protocol it is a state of.
    #[must_use]
    pub fn protocol(self) -> TimedProtocol {
        match self {
            Self::Established => TimedProtocol::Tcp,
            Self::Unreplied | Self::Replied => TimedProtocol::Udp,
        }
    }
}

/// A chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Chain {
    /// Its name.
    pub name: String,
    /// The line it is shown at.
    #[serde(skip)]
    pub line: usize,
    /// What it is for, as the text shows it at its top.
    pub comment: Option<String>,
    /// Where the kernel hooks it, for a base chain; `None` for a chain only
    /// a jump reaches, which atomos writes none of.
    pub base: Option<Base>,
    /// Its rules, in order.
    pub rules: Vec<Rule>,
}

/// Where a base chain hangs and what it does with what reaches its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Base {
    /// Its type.
    pub kind: ChainKind,
    /// The hook.
    pub hook: Hook,
    /// Its priority, a number: nftables' names (`raw`, `filter`) are
    /// shown for theirs of the `inet` family.
    pub priority: i32,
    /// What happens to what no rule decides.
    pub policy: Policy,
}

/// A base chain's type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChainKind {
    /// `filter`.
    Filter,
    /// `nat`.
    Nat,
    /// `route`.
    Route,
}

/// A netfilter hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Hook {
    /// Before the routing decision, for everything that arrives.
    Prerouting,
    /// For what is addressed to the machine.
    Input,
    /// For what crosses it.
    Forward,
    /// For what it sends.
    Output,
    /// For everything that leaves.
    Postrouting,
}

/// A base chain's policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Policy {
    /// `accept`.
    Accept,
    /// `drop`.
    Drop,
}

/// One rule: its terms, which nftables evaluates left to right.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// The line it is shown at.
    #[serde(skip)]
    pub line: usize,
    /// What the rules from it on are for, as the text shows it above it
    /// after an empty line.
    pub heading: Option<String>,
    /// Why it is there, as the text shows it after it.
    pub comment: Option<String>,
    /// Its terms.
    pub terms: Vec<Term>,
}

impl Rule {
    /// Its terms in nftables' language, without its comment: what a
    /// refutation quotes.
    #[must_use]
    pub fn text(&self) -> String {
        shown::terms(&self.terms)
    }
}

/// One term of a rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Term {
    /// A test of the packet: the rule goes on only where it holds.
    Match(Match),
    /// Something done, after which the rule goes on.
    Statement(Statement),
    /// The end of the packet's way through the chain.
    Verdict(Verdict),
}

/// A test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Match {
    /// A field compared with values: equal to one of them, or, `negated`,
    /// to none.
    Field {
        /// The field.
        field: Field,
        /// Whether it is `!=`.
        negated: bool,
        /// The values.
        values: Values,
    },
    /// Several fields together, `a . b . c`, compared with tuples of
    /// values: equal to one of them, or, `negated`, to none.
    Concatenation {
        /// The fields, in order.
        fields: Vec<Field>,
        /// Whether it is `!=`.
        negated: bool,
        /// The tuples, each a value of every field, in order.
        tuples: Vec<Vec<Values>>,
    },
    /// A field looked up in a named set: in it, or, `negated`, not.
    Member {
        /// The field.
        field: Field,
        /// The port joined to it, `a . udp dport`, where the set's
        /// elements are an address and a port.
        port: Option<Field>,
        /// Whether it is `!=`.
        negated: bool,
        /// The set's name.
        set: String,
    },
    /// The TCP flags under a mask compared with a value: `tcp flags &
    /// (fin|syn) == fin|syn`; and `tcp flags syn`, which is `tcp flags &
    /// syn != 0`.
    Flags {
        /// The mask, a bit for each of `fin`, `syn`, `rst`, `psh`, `ack`,
        /// `urg`, in that order from the lowest.
        mask: u8,
        /// The value.
        value: u8,
        /// Whether it is `!=`.
        negated: bool,
    },
    /// An IPv4 fragment: `ip frag-off & 0x3fff != 0`.
    Fragment,
    /// An IPv6 packet that carries a fragment header: `exthdr frag exists`.
    Ipv6Fragment,
    /// What the routing table says the destination is: `fib daddr type`,
    /// and with the interface the packet came in on, `fib daddr . iif
    /// type`.
    Destination {
        /// Whether the interface the packet came in on is part of the
        /// question.
        per_interface: bool,
        /// Whether it is `!=`.
        negated: bool,
        /// The kinds compared with.
        kinds: Vec<AddressKind>,
    },
    /// What the routing table says the source is: `fib saddr type`.
    Source {
        /// Whether it is `!=`.
        negated: bool,
        /// The kinds compared with.
        kinds: Vec<AddressKind>,
    },
    /// No route back to the source: `fib saddr . mark . iif oif missing`,
    /// strict, through the interface it came in on; `fib saddr oif
    /// missing`, loose, through any.
    ReversePathMissing {
        /// Whether the route back must be through the interface the packet
        /// came in on.
        strict: bool,
    },
    /// A set a rule writes as packets pass, `update @set { key }` or `add
    /// @set { key }`, which matches as long as the set takes the key -- or,
    /// with a meter inside, where the key's meter goes over.
    Update {
        /// Whether a key the set holds has its element renewed
        /// (`update`) or kept as it was (`add`).
        renews: bool,
        /// The set.
        set: String,
        /// What it is keyed by.
        key: Field,
        /// The port joined to the key, `a . udp sport`, where the set's
        /// elements are an address and a port.
        port: Option<Field>,
        /// The leading bits of the key the element stands for, where not
        /// all: `ip6 saddr and ffff:ffff:ffff:ffff::`, an IPv6 source by
        /// its /64.
        prefix: Option<u8>,
        /// The meter inside the element, if any.
        meter: Option<Meter>,
        /// Whether the element counts what matched it, `counter`: it
        /// decides nothing.
        counted: bool,
    },
    /// An anonymous limit, `limit rate [over] ...`.
    Limit(Rate),
    /// A named limit, `limit name "x"`.
    NamedLimit(String),
    /// Bits of what the transport header carries, compared with a value:
    /// `@th,64,32 0x1000000`, the first word after a UDP header. No
    /// dimension of the header space holds a packet's content, so the
    /// evaluation asks it as a question of run time, both answers followed.
    Carried {
        /// The first bit, counted from the transport header's start.
        offset: u32,
        /// How many bits.
        length: u32,
        /// The value they are compared with.
        value: u128,
    },
    /// The connection's mark under a mask compared with a value, `ct mark &
    /// 0x40000000 == 0x00000000`: holds where every bit of the mask is as
    /// the value has it. A packet of no connection -- an invalid one, an
    /// untracked one -- has no mark to read, and the kernel ends the rule
    /// there.
    ConnectionMark {
        /// The bits read.
        mask: u32,
        /// What they are compared with, no bit of it outside the mask.
        value: u32,
    },
    /// The time the connection has left before the tracker forgets it,
    /// compared with a time: `ct expiration > 2m`. What a connection has
    /// left is the tracker's to say as packets come, which no field of the
    /// space holds: the evaluation asks it as a question of run time. A
    /// packet of no connection has no time to read, and the kernel ends the
    /// rule there.
    Expiration {
        /// How it is compared.
        comparison: Comparison,
        /// The time compared with, in milliseconds.
        milliseconds: u64,
    },
}

/// How a value is compared with another, as nftables writes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Comparison {
    /// `==`, or nothing written.
    Equal,
    /// `!=`.
    NotEqual,
    /// `<`.
    Less,
    /// `<=`.
    LessOrEqual,
    /// `>`.
    Greater,
    /// `>=`.
    GreaterOrEqual,
}

/// The meter inside a set's element.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Meter {
    /// `limit rate [over] ...`: where over, matches where the key's rate
    /// is over; where not, while it is within.
    Rate(Rate),
    /// `ct count over n`: matches where the key holds more connections.
    CountOver(u32),
}

impl Meter {
    /// Whether it matches only where its key has had more than its share:
    /// a rate over, or a count over.
    #[must_use]
    pub fn over(self) -> bool {
        match self {
            Self::Rate(rate) => rate.over,
            Self::CountOver(_) => true,
        }
    }
}

/// What the routing table says an address is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AddressKind {
    /// One of the machine's own.
    Local,
    /// A broadcast address.
    Broadcast,
    /// A multicast address.
    Multicast,
    /// A unicast address elsewhere.
    Unicast,
}

impl AddressKind {
    /// Its word in nftables' language.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Broadcast => "broadcast",
            Self::Multicast => "multicast",
            Self::Unicast => "unicast",
        }
    }
}

/// Something a rule does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Statement {
    /// `counter`, or `counter name "x"`: counted, nothing changed.
    Counter(Option<String>),
    /// `log prefix "..." level ...`: logged, nothing changed.
    Log {
        /// What each line the kernel logs begins with.
        prefix: String,
        /// The level it is logged at.
        level: Level,
    },
    /// `notrack`: kept from the connection tracker, which then calls the
    /// packet untracked.
    Notrack,
    /// `meta mark set <n>`.
    Mark(u32),
    /// `meta mark set iifname map { "a" : 1, ... }`: the mark of the
    /// interface the packet came in on.
    MarkByInterface(Vec<(String, u32)>),
    /// `ct timeout set "x"`: the connection's timeouts, named.
    Timeout(String),
    /// `tcp option maxseg size set rt mtu`: a SYN's segment size made one
    /// the route holds.
    ClampSegment,
    /// `tcp window set <n>`: the window a TCP segment announces written,
    /// its checksum mended with it -- a write of the packet's own bytes,
    /// which every later test of the window reads.
    Window(u16),
    /// `masquerade`: what leaves takes the address of the interface it
    /// leaves by.
    Masquerade,
    /// `ct mark set ct mark | <bits>`: the bits added to the connection's
    /// mark, which every later test on the packet's way and every later
    /// packet of the connection reads. A packet of no connection has no
    /// mark to read, and the kernel ends the rule there.
    ConnectionMark(u32),
}

/// The level a packet is logged at, syslog's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Level {
    /// `warn`, 4.
    Warning,
    /// `notice`, 5.
    Notice,
    /// `info`, 6.
    Info,
}

impl Level {
    /// Its word in nftables' language.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Warning => "warn",
            Self::Notice => "notice",
            Self::Info => "info",
        }
    }

    /// Its number, syslog's.
    #[must_use]
    pub fn number(self) -> u32 {
        match self {
            Self::Warning => 4,
            Self::Notice => 5,
            Self::Info => 6,
        }
    }
}

/// How a rule ends a packet's way through its chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Verdict {
    /// `accept`: on to the next chain of the hook.
    Accept,
    /// `drop`.
    Drop,
    /// `synproxy ...`: answered by the SYN proxy, which takes the packet.
    Synproxy(Synproxy),
    /// `reject with tcp reset`: the packet dropped, and its sender answered
    /// with a TCP reset. In the `inet` family nftables makes the rule TCP's
    /// alone, by a test of the protocol the kernel meets before any of the
    /// rule's statements: a packet of another protocol goes on to the next
    /// rule as if the rule were not there.
    Reset,
    /// `redirect`, in a chain of type `nat` on the prerouting hook: the
    /// destination translated to the machine's own address on the
    /// interface the packet came in on, its port kept -- on to the next
    /// chain of the hook, addressed to the machine. The kernel translates a
    /// connection's first packet so, and every packet of the connection
    /// after it in the same way; a packet the tracker finds invalid or
    /// leaves untracked it never translates.
    Redirect,
}

/// What the SYN proxy answers a client's SYN with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Synproxy {
    /// The segment size it announces, `mss`.
    pub mss: u16,
    /// The window scale it announces, `wscale`.
    pub window_scale: u8,
    /// Whether it answers with a timestamp, in which the cookie keeps the
    /// client's window scale and SACK, `timestamp`.
    pub timestamp: bool,
    /// Whether it lets the client acknowledge selectively, `sack-perm`.
    pub selective: bool,
}

/// A field of a packet, or of its connection, that a rule reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Field {
    /// The interface it came in on, `iifname`.
    InputInterface,
    /// The interface it leaves by, `oifname`.
    OutputInterface,
    /// The address family, `meta nfproto`.
    Family,
    /// The transport protocol, `meta l4proto`.
    Protocol,
    /// `ip saddr`.
    Ipv4Source,
    /// `ip daddr`.
    Ipv4Destination,
    /// `ip6 saddr`.
    Ipv6Source,
    /// `ip6 daddr`.
    Ipv6Destination,
    /// `ip6 hoplimit`: how many routers more an IPv6 packet may cross,
    /// which a router lowers by one as it forwards it.
    Ipv6HopLimit,
    /// `ether saddr`.
    HardwareSource,
    /// `tcp sport`.
    TcpSourcePort,
    /// `tcp dport`.
    TcpDestinationPort,
    /// `tcp window`: the window a TCP segment announces.
    TcpWindow,
    /// `udp sport`.
    UdpSourcePort,
    /// `udp dport`.
    UdpDestinationPort,
    /// `th dport`: the transport header's destination port, whatever the
    /// protocol.
    TransportDestinationPort,
    /// `icmp type`.
    IcmpType,
    /// `icmpv6 type`.
    Icmpv6Type,
    /// `ct state`.
    ConnectionState,
    /// `ct direction`.
    ConnectionDirection,
    /// `ct original proto-dst`: the port the connection began to.
    OriginalDestinationPort,
    /// `meta skuid`: the account whose process opened the socket a packet
    /// leaves by, compared by its name, which the loader makes the
    /// account's number on the machine. A packet of no such socket -- one
    /// the kernel sends itself, an ICMP error or a reset -- has no owner,
    /// and no test of it holds, `!=` or not: the kernel ends the rule
    /// there. An arriving packet may carry its socket already (the kernel's
    /// early demultiplexing), so the evaluation of what arrives leaves its
    /// owner open.
    SocketUser,
}

impl Field {
    /// The field as nftables writes it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::InputInterface => "iifname",
            Self::OutputInterface => "oifname",
            Self::Family => "meta nfproto",
            Self::Protocol => "meta l4proto",
            Self::Ipv4Source => "ip saddr",
            Self::Ipv4Destination => "ip daddr",
            Self::Ipv6Source => "ip6 saddr",
            Self::Ipv6Destination => "ip6 daddr",
            Self::Ipv6HopLimit => "ip6 hoplimit",
            Self::HardwareSource => "ether saddr",
            Self::TcpSourcePort => "tcp sport",
            Self::TcpDestinationPort => "tcp dport",
            Self::TcpWindow => "tcp window",
            Self::UdpSourcePort => "udp sport",
            Self::UdpDestinationPort => "udp dport",
            Self::TransportDestinationPort => "th dport",
            Self::IcmpType => "icmp type",
            Self::Icmpv6Type => "icmpv6 type",
            Self::ConnectionState => "ct state",
            Self::ConnectionDirection => "ct direction",
            Self::OriginalDestinationPort => "ct original proto-dst",
            Self::SocketUser => "meta skuid",
        }
    }
}

/// The values a field is compared with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Values {
    /// Names: of interfaces, or of accounts.
    Names(Vec<String>),
    /// Closed intervals of the field's numbers.
    Intervals(Vec<Interval>),
}

/// A closed interval of a field's numbers, `first..=last`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Interval {
    /// The first number in it.
    pub first: u128,
    /// The last number in it.
    pub last: u128,
}

impl Interval {
    /// The interval of one number.
    #[must_use]
    pub fn of(number: u128) -> Self {
        Self {
            first: number,
            last: number,
        }
    }
}

/// The numbers nftables gives a connection's states, and that the
/// evaluation reads [`Field::ConnectionState`] by.
pub mod states {
    /// `invalid`.
    pub const INVALID: u128 = 1;
    /// `established`.
    pub const ESTABLISHED: u128 = 2;
    /// `related`.
    pub const RELATED: u128 = 4;
    /// `new`.
    pub const NEW: u128 = 8;
    /// `untracked`.
    pub const UNTRACKED: u128 = 64;
}

/// The numbers of the address families, as `meta nfproto` reads them.
pub mod families {
    /// `ipv4`.
    pub const IPV4: u128 = 2;
    /// `ipv6`.
    pub const IPV6: u128 = 10;
}

/// The transport protocols' numbers (IANA's).
pub mod protocols {
    /// ICMP.
    pub const ICMP: u128 = 1;
    /// TCP.
    pub const TCP: u128 = 6;
    /// UDP.
    pub const UDP: u128 = 17;
    /// `ICMPv6`.
    pub const ICMPV6: u128 = 58;
}

/// The ICMP types nftables names, by their numbers: of ICMP, then of
/// `ICMPv6`.
pub mod icmp {
    /// ICMP's, as nftables names them.
    pub const V4: &[(&str, u128)] = &[
        ("echo-reply", 0),
        ("destination-unreachable", 3),
        ("source-quench", 4),
        ("redirect", 5),
        ("echo-request", 8),
        ("router-advertisement", 9),
        ("router-solicitation", 10),
        ("time-exceeded", 11),
        ("parameter-problem", 12),
        ("timestamp-request", 13),
        ("timestamp-reply", 14),
        ("info-request", 15),
        ("info-reply", 16),
        ("address-mask-request", 17),
        ("address-mask-reply", 18),
    ];

    /// `ICMPv6`'s, as nftables names them; of two names of one number
    /// the first is the one nftables shows.
    pub const V6: &[(&str, u128)] = &[
        ("destination-unreachable", 1),
        ("packet-too-big", 2),
        ("time-exceeded", 3),
        ("parameter-problem", 4),
        ("echo-request", 128),
        ("echo-reply", 129),
        ("mld-listener-query", 130),
        ("mld-listener-report", 131),
        ("mld-listener-done", 132),
        ("mld-listener-reduction", 132),
        ("nd-router-solicit", 133),
        ("nd-router-advert", 134),
        ("nd-neighbor-solicit", 135),
        ("nd-neighbor-advert", 136),
        ("nd-redirect", 137),
        ("router-renumbering", 138),
        ("mld2-listener-report", 143),
    ];

    /// The number of the `ICMPv6` type nftables names `name`, or writes
    /// as that number.
    #[must_use]
    pub fn v6(name: &str) -> Option<u128> {
        V6.iter()
            .find(|(known, _)| *known == name)
            .map(|(_, number)| *number)
            .or_else(|| name.parse::<u8>().ok().map(u128::from))
    }
}
