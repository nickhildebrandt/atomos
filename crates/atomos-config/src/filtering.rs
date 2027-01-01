// SPDX-License-Identifier: Apache-2.0

//! What the firewall decides before it tracks a connection, and how large
//! its table of them is: flood and spoofing protection, derived from the
//! configuration and from nothing else (§12, the gateway-security research's
//! first block).
//!
//! The firewall writes its rules from this, and the claims hold the machine
//! to it; two writers of one decision would be two decisions.
//!
//! - **The SYN proxy** answers the handshake of a TCP opening on a network
//!   the internet reaches into, with a cookie, before the kernel keeps any
//!   state for it -- once its SYNs come faster than its threshold, a rate
//!   below which they take the tracked path with every option the client
//!   offered: a flood of forged SYNs costs a computation and no entry in the
//!   connection table, and a client loses nothing while there is none
//!   ([`proxied`], [`threshold`]).
//! - **Reverse-path filtering** drops a packet whose source this machine
//!   would not answer through the interface it arrived on: strict on every
//!   interface, loose on a tunnel, whose peers are routed asymmetrically by
//!   nature ([`Config::tunnels`]).
//! - **Bogons**: on a network the internet reaches into, a new conversation
//!   from an address no internet sender has ([`BOGONS`], RFC 6890) to an
//!   address of this machine's that the internet routes to is a forgery.
//! - **What no router forwards**: a new conversation to or from a block
//!   the registry marks not forwardable never crosses the machine
//!   ([`UNFORWARDED`], RFC 3927 section 7).
//! - **Fragments** addressed to this machine on a network where nothing it
//!   runs or translates can need one are dropped before the kernel
//!   spends memory reassembling them ([`unfragmented`]).
//! - **The connection table** is a share of the memory where the machine
//!   carries other machines' connections ([`connection_share`]), never less
//!   than the size every client's ceiling is a sixteenth of; a connection
//!   this machine translates is forgotten idle after [`ESTABLISHED_SECONDS`]
//!   ([`translated`]), every other after the kernel's five days. On a
//!   machine that dials a PPPoE session the tracker counts what each
//!   connection carried and stamps when it began ([`accounted`]).
//! - **`WireGuard` on a network the internet reaches into** is kept from
//!   the tracker altogether ([`untracked`]): a forged datagram is never an
//!   entry, and `WireGuard`'s own limit of handshakes per sender guards it.
//!
//! - **The resolver's way out in the clear** is held to the servers its
//!   configuration names for it ([`walled`]): what its own account sends to
//!   port 53 by a way out to anybody else is dropped, counted and said.
//!
//! This is IPv4's. IPv6 may be on nowhere but where the machine joins, as
//! a client, a network atomos does not manage (A-6, Q-570), as
//! [`crate::ipv6`] derives it, which also holds IPv6's bogons
//! ([`crate::ipv6::BOGONS`]); the firewall module writes the rest of it --
//! the unspecified source, strict reverse-path filtering, and IPv6 dropped
//! before the connection tracker on every other link. The loopback's
//! address and multicast as sources the kernel drops itself. The SYN proxy
//! and the untracked `WireGuard` ports are on a network the internet
//! reaches into, which IPv6 never is.

use std::fmt::Write as _;
use std::sync::LazyLock;

use atomos_ip_address::{Family, Prefix, Reach, Scope};

use crate::openings::{Of, Opening};
use crate::schema::Config;
use crate::schema::firewall::Protocol;
use crate::schema::networks::Network;

/// The IPv4 networks no sender on the internet has: every block of IANA's
/// IPv4 Special-Purpose Address Registry (RFC 6890, as updated by RFC 8190)
/// marked *globally reachable: false*, less the blocks inside them marked
/// true -- 192.0.0.9 and 192.0.0.10, the Port Control Protocol's and TURN's
/// anycast, carved out of 192.0.0.0/24 -- and, beside them, multicast, the
/// reserved block and the limited broadcast, 224.0.0.0/3, which is never a
/// source at all (RFC 1112, RFC 1122 3.2.1.3): the blocks of
/// [`atomos_ip_address::Reach::Limited`], drawn from the one scope table,
/// which a test holds to dated copies of the registries (decision 0364).
pub static BOGONS: LazyLock<Vec<Prefix>> =
    LazyLock::new(|| atomos_ip_address::blocks(Family::Ipv4, |_, reach| reach == Reach::Limited));

/// The sources no packet has on any interface but the loopback: the
/// loopback's own and multicast, the reserved block and the limited
/// broadcast -- the blocks of those scopes, `127.0.0.0/8` and
/// `224.0.0.0/3`. Linux's routing drops them too, but only after the
/// connection tracker has looked each one up; `0.0.0.0/8` is the kernel's
/// own case and [`UNSPECIFIED_SOURCE_TO`] says when.
pub static MARTIANS: LazyLock<Vec<Prefix>> = LazyLock::new(|| {
    atomos_ip_address::blocks(Family::Ipv4, |scope, _| {
        matches!(
            scope,
            Scope::Loopback | Scope::Multicast | Scope::Reserved | Scope::Broadcast
        )
    })
});

/// The IPv4 networks no router forwards to or from (RFC 3927 section 7, a
/// MUST of the link-local block's; RFC 6890 section 2.2.2): every block of
/// IANA's IPv4 Special-Purpose Address Registry marked *forwardable:
/// false*, less the blocks inside them marked true -- `192.0.0.0/29`,
/// `192.0.0.9` and `192.0.0.10` carved out of `192.0.0.0/24` -- drawn from
/// the one scope table (decision 0364), and less the three blocks of the
/// documentation (RFC 5737), where `atomos test`'s world plays the
/// internet: they never route on the internet, so forwarding them costs
/// nothing outside a test (norms-r6; the departure is written in the
/// firewall module's page). Dropped, counted, where the machine forwards
/// ([`UNFORWARDED_SET`]).
pub static UNFORWARDED: LazyLock<Vec<Prefix>> = LazyLock::new(|| {
    atomos_ip_address::unforwarded(Family::Ipv4, |scope| scope != Scope::Documentation)
});

/// The set [`UNFORWARDED`] is in the ruleset, constant.
pub const UNFORWARDED_SET: &str = "unforwarded";

/// The counter of what the forward chain drops to or from [`UNFORWARDED`].
pub const UNFORWARDED_COUNTED: &str = "dropped.unforwarded";

/// [`UNFORWARDED`] as nftables writes a set's elements.
#[must_use]
pub fn unforwarded() -> Vec<String> {
    elements(&UNFORWARDED)
}

/// Where a packet from `0.0.0.0/8` may go: a client without an address
/// asking for one, to the limited broadcast, and the local multicast its
/// group reports go to -- what the kernel itself takes from it
/// (`ip_route_input_mc`, `ip_route_input_slow`).
pub const UNSPECIFIED_SOURCE_TO: &[&str] = &["224.0.0.0/24", "255.255.255.255"];

/// The receive buffer of a TCP socket the image gives the kernel, in bytes,
/// `net.ipv4.tcp_rmem`: the least, the first and the most -- Linux's own
/// defaults, written where the SYN proxy answers, so that the window scale it
/// announces is derived from what the image says rather than from what a
/// kernel happens to default to ([`WINDOW_SCALE`]).
pub const RECEIVE_BUFFER: [u32; 3] = [4_096, 131_072, 6_291_456];

/// The most receive buffer a program may ask for of any socket, in bytes,
/// `net.core.rmem_max`: Linux's own default, written beside
/// [`RECEIVE_BUFFER`] for the same reason.
pub const RECEIVE_BUFFER_ASKED: u32 = 212_992;

/// The window scale the SYN proxy announces: the server's own, which Linux
/// derives from the larger of [`RECEIVE_BUFFER`]'s most and
/// [`RECEIVE_BUFFER_ASKED`] ([`window_scale`]) -- 7, of 6 MiB. The proxy does
/// not rewrite the scale of what follows, so the two have to agree: a
/// server that announced more would be sent more than it has room for. A
/// service that sets its own `SO_RCVBUF` lowers its scale below this, which
/// the claim `firewall:window_scale` finds on the booted machine.
pub const WINDOW_SCALE: u8 = window_scale(RECEIVE_BUFFER[2], RECEIVE_BUFFER_ASKED);

/// The window scale Linux announces in a listening socket's SYN-ACK, of the
/// most of its receive buffer, `most`, and the most a program may ask for,
/// `asked` (`tcp_select_initial_window`): the least shift at which the
/// larger of the two fits in a segment's sixteen bits, at most RFC 7323's
/// 14.
#[must_use]
pub const fn window_scale(most: u32, asked: u32) -> u8 {
    let mut space = if most > asked { most } else { asked };
    let mut scale = 0;
    while space > 0xffff && scale < 14 {
        space >>= 1;
        scale += 1;
    }
    scale
}

/// What part of the connection table a flood of forged SYNs may hold below
/// the SYN proxy's thresholds, every port together: a sixteenth, as much as
/// one client's forwarded connections may hold of it (Q-156) -- 8,192
/// entries of the least table, 41,943 of a router of 4 GiB.
pub const FLOOD_SHARE: u64 = 16;

/// How long the tracker keeps the entry of a handshake nobody completes, at
/// the longest, in seconds: `nf_conntrack_tcp_timeout_syn_sent`, two minutes
/// -- longer than its `syn_recv` of one, refreshed while the server sends
/// its SYN-ACK again over 31 seconds.
pub const HANDSHAKE_SECONDS: u64 = 120;

/// How long the tracker keeps the entry of a handshake whose SYN-ACK went
/// back and that nobody completed, in seconds:
/// `nf_conntrack_tcp_timeout_syn_recv`, one minute, refreshed while the
/// server sends its SYN-ACK again -- the longest an entry lives whose
/// packets in the direction the connection began the tracker calls
/// established before a segment within its window moved it on.
pub const HANDSHAKE_ANSWERED_SECONDS: u64 = 60;

/// The segment size the SYN proxy announces, which it has to announce
/// before it knows the path: 1,380 bytes, what a path through a `WireGuard`
/// tunnel of its default MTU, 1,420, holds -- the narrowest path a client
/// commonly comes over, and below what a PPPoE session (1,452), DS-Lite's
/// tunnel (1,420) and a cloud's overlay network (1,410) hold. A
/// segment too large for the path is lost until path MTU discovery finds
/// out, which a firewall in its way may never let it; one a little smaller
/// than the path costs a few per cent, and only under a flood, as the proxy
/// answers nothing else.
pub const PROXIED_MSS: u16 = 1_380;

/// The window the SYN proxy's SYN-ACK announces, in bytes: one, written by
/// the ruleset over the kernel's none (`synproxy_send_client_synack`
/// announces none until the server's connection exists). A client that
/// speaks first then has room to send: one whose handshake ACK, or whose
/// SYN the proxy sends the server, was lost sends one byte at the cookie's
/// own sequence number, which the proxy checks and hands on -- at none a
/// Linux client probes one below, which the proxy refuses for as long as
/// the client lives (measurement 0354, sections 5 and 6; synproxytrace: 104
/// of 10,000 clients hung at 0.5 % loss, none with one byte). One byte and no more: a window of a
/// segment lets a client send its whole request before the proxy has
/// handed it on, and that race reset 1.6 % of them at 0.5 % loss.
pub const PROXIED_WINDOW: u16 = 1;

/// A TCP opening the SYN proxy answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proxied {
    /// The network the internet reaches into.
    pub network: String,
    /// The port.
    pub port: u16,
    /// The named limit its SYNs are kept from the tracker above
    /// ([`handshake_limit`]), whose rate `atomos-connection-table` derives
    /// from the table at every start ([`threshold`]).
    pub limit: String,
    /// Why the port is open.
    pub because: String,
}

/// Every TCP opening on a network the internet reaches into, which the SYN
/// proxy answers under a flood -- in the order of the openings.
#[must_use]
pub fn proxied(config: &Config) -> Vec<Proxied> {
    crate::openings::openings(config)
        .into_iter()
        .filter(|opening| is_proxied(config, opening))
        .map(|opening| Proxied {
            limit: handshake_limit(opening.network(), opening.port()),
            network: opening.network().to_owned(),
            port: opening.port(),
            because: opening.because().to_owned(),
        })
        .collect()
}

/// The name of the SYNs to `port` on `network`: `handshakes.` and both --
/// the variable a rule names its limit by (`limit name $<name>`), the
/// limit `atomos-connection-table` writes for the table it sizes, and,
/// with [`LEAST_LIMIT`] after it, the image's limit for the least table.
#[must_use]
pub fn handshake_limit(network: &str, port: u16) -> String {
    format!("handshakes.{network}.tcp{port}")
}

/// What follows a port's name ([`handshake_limit`]) in the name of the
/// image's limit for the least table, which the variable of the port's
/// name names until the start's file names another.
pub const LEAST_LIMIT: &str = ".least";

/// The rate of SYNs, a second, above which the SYN proxy answers those of
/// one of `openings` proxied openings, on a table of `entries` -- and below
/// which they are tracked as any other: what keeps the entries a flood
/// below every threshold leaves in the table, for [`HANDSHAKE_SECONDS`]
/// each, under its [`FLOOD_SHARE`]th -- 68 for one opening on the least
/// table, half that for two, 349 for one on a router of 4 GiB -- and never
/// less than one. A client of a port under no flood keeps every option it
/// offered; one above it loses its window scale and SACK where it sends no
/// timestamp, as the cookie has nowhere else to keep them: a public service
/// that takes more SYNs than this honestly is answered by the proxy all the
/// time. `atomos-connection-table` works the same out for its table
/// (`atomos_connection_table::threshold`), and a property test holds the two
/// equal (`atomos-modules`' `tests/filtering.rs`).
#[must_use]
pub fn threshold(entries: u64, openings: usize) -> u64 {
    let openings = u64::try_from(openings.max(1)).unwrap_or(u64::MAX);
    (entries / FLOOD_SHARE / HANDSHAKE_SECONDS / openings).max(1)
}

/// The text of the SYN proxy's thresholds for the least table the image
/// carries (`atomos_connection_table::LEAST_HANDSHAKES`), for a table of
/// `entries`: for each port's name of `limits`, a limit of that name and
/// [`LEAST_LIMIT`] at the threshold of all of them, and the variable of the
/// port's name, which names it.
#[must_use]
pub fn handshake_limits(entries: u64, limits: &[String]) -> String {
    let rate = threshold(entries, limits.len());
    let mut out = String::new();
    for name in limits {
        let _ = write!(
            out,
            "limit {name}{LEAST_LIMIT} {{\n\trate over {rate}/second\n}}\n\
             define {name} = \"{name}{LEAST_LIMIT}\"\n"
        );
    }
    out
}

/// The text of the thresholds written at every start
/// (`atomos_connection_table::HANDSHAKES`), for a table of `entries`: for
/// each port's name of `limits`, a limit of that name at the threshold of
/// all of them, and the variable of the port's name redefined to name it --
/// the text
/// `atomos-connection-table` writes for the table it sizes
/// (`atomos_connection_table::handshakes`, which a property test holds to
/// it).
#[must_use]
pub fn sized_handshake_limits(entries: u64, limits: &[String]) -> String {
    let rate = threshold(entries, limits.len());
    let mut out = String::new();
    for name in limits {
        let _ = write!(
            out,
            "limit {name} {{\n\trate over {rate}/second\n}}\nredefine {name} = \"{name}\"\n"
        );
    }
    out
}

/// Whether `opening` is one the SYN proxy answers: a TCP port on a network
/// the internet reaches into -- but not the backup's endpoint, a pair's
/// failover or a cluster's ports, each accepted from one address alone
/// (Q-454, decisions 0128 and 0148).
/// There a SYN forged from any other is dropped before the tracker confirms
/// an entry of it, and one forged from that address is held to the
/// handshakes its sender may begin ([`crate::openings::HANDSHAKES_BEGUN`]),
/// so that no flood fills the table; a proxy would answer every
/// forger's SYN with a cookie that no rule after it lets through.
#[must_use]
pub fn is_proxied(config: &Config, opening: &Opening) -> bool {
    opening.protocol() == Protocol::Tcp
        && !matches!(
            opening.of(),
            Of::Backup(_) | Of::Failover(_) | Of::Cluster(_)
        )
        && config.is_exposed(opening.network())
}

/// A port a `WireGuard` access or a link listens on, on a network the
/// internet reaches into: kept from the tracker both ways, so that a forged
/// datagram costs no entry -- one each, unreplied, were it tracked. Its
/// guard is `WireGuard`'s own: a handshake costs a sender a cookie once the
/// device is under load, and every sender's handshakes are limited
/// (`wg_ratelimiter`); the ruleset's ceiling beside it counts handshakes by
/// the datagram's message type
/// ([`crate::openings::Counting::HandshakeBegunOrAnswered`]), as what is
/// never tracked is no new connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Untracked {
    /// The network the internet reaches into.
    pub network: String,
    /// The UDP port.
    pub port: u16,
    /// Why the port is open.
    pub because: String,
}

/// Every `WireGuard` port on a network the internet reaches into, in the
/// order of the openings.
#[must_use]
pub fn untracked(config: &Config) -> Vec<Untracked> {
    crate::openings::openings(config)
        .into_iter()
        .filter(|opening| is_untracked(config, opening))
        .map(|opening| Untracked {
            network: opening.network().to_owned(),
            port: opening.port(),
            because: opening.because().to_owned(),
        })
        .collect()
}

/// Whether `opening` is kept from the tracker ([`Untracked`]).
#[must_use]
pub fn is_untracked(config: &Config, opening: &Opening) -> bool {
    opening.protocol() == Protocol::Udp
        && matches!(opening.of(), Of::WireGuard(_) | Of::Link(_))
        && config.is_exposed(opening.network())
}

/// The account the machine's own resolver, Unbound, runs as from its
/// first instruction: its package's, which its unit names, and which the
/// firewall's `meta skuid` names its questions by.
pub const RESOLVER_ACCOUNT: &str = "unbound";

/// The counter of what the resolver would have asked in the clear of a
/// server its configuration does not name ([`walled`]).
pub const ASKED_IN_THE_CLEAR: &str = "clear.unbound";

/// What the kernel's log says of each such question, ten a second at most:
/// the resolver's unit by its name.
pub const IN_THE_CLEAR_SAID: &str = "atomos-in-the-clear unbound.service: ";

/// Where the machine's own resolver may ask in the clear beyond the machine
/// ([`walled`]).
#[derive(Debug, Clone)]
pub struct Walled<'c> {
    /// The networks the internet is behind, each a way out, whose
    /// interfaces the resolver's questions to port 53 are held on.
    pub ways_out: Vec<&'c crate::schema::networks::Network>,
    /// The servers it asks on port 53 there, by their addresses, each once
    /// and in order: the resolvers of `dns.upstream` where `dns.tls_name:
    /// none` asks them in the clear. The project's resolvers are asked over
    /// TLS alone, on port 853 (roadmap M5.132), and are none of them.
    pub named: Vec<String>,
}

/// Where `config`'s own resolver may ask in the clear beyond the machine: a
/// second wall behind its configuration (block routerplainwall, roadmap
/// M4.215). Its own account's questions to port 53 by a way out go to the
/// servers its configuration names for it in the clear and to nobody else
/// -- a name Unbound would resolve from the root's servers by itself, as it
/// did beneath its zones of a policy's until each had its cover (rootleak,
/// 2026-12-26), is dropped, counted ([`ASKED_IN_THE_CLEAR`]) and said
/// ([`IN_THE_CLEAR_SAID`]) rather than leaving. Nothing inside the house
/// and no other program's traffic is held. None where the machine runs no
/// resolver of its own, or has no way out.
#[must_use]
pub fn walled(config: &Config) -> Option<Walled<'_>> {
    if !matches!(
        config.resolution(),
        crate::schema::dns::Resolution::Local(_)
    ) {
        return None;
    }
    let ways_out = config.ways_out();
    if ways_out.is_empty() {
        return None;
    }
    // The project's resolvers are asked over TLS alone, on port 853
    // (roadmap M5.132): none of them is named here. Nothing asks them in the
    // clear any more: a machine a network of somebody else's hands a
    // resolver runs none of its own (`Resolution::Assigned`), and no wall
    // is written for it; and a machine whose clock is not yet right is
    // shown a certificate whose issuer begins no later than its image's
    // epoch, nothing falling back to port 53 (docs/modules/unbound.md,
    // D-20261224-0545).
    let mut named: Vec<String> = Vec::new();
    if let Some(block) = config.forwards_to()
        && block.value.proven_name().is_none()
    {
        named.extend(
            block
                .value
                .upstream
                .iter()
                .map(|resolver| resolver.value.clone()),
        );
    }
    named.sort_unstable();
    named.dedup();
    Some(Walled { ways_out, named })
}

/// The networks this machine translates connections out of, as the
/// ruleset's `masquerade` names them: each way out a route leads to. A
/// connection that leaves by one -- another machine's, or this machine's own
/// -- is remembered idle for [`ESTABLISHED_SECONDS`].
#[must_use]
pub fn translated(config: &Config) -> Vec<&str> {
    config
        .networks
        .iter()
        .map(|network| network.name.value.as_str())
        .filter(|name| translates_out_of(config, name))
        .collect()
}

/// [`BOGONS`] as nftables writes a set's elements.
#[must_use]
pub fn bogons() -> Vec<String> {
    elements(&BOGONS)
}

/// `networks` as nftables writes a set's elements: a network of one
/// address as that address.
fn elements(networks: &[Prefix]) -> Vec<String> {
    networks
        .iter()
        .map(|network| {
            if network.length() == 32 {
                network.address().to_string()
            } else {
                network.to_string()
            }
        })
        .collect()
}

/// The networks on which no fragment addressed to this machine is expected:
/// every network but one where it answers a protocol that may come in
/// fragments -- an operator's UDP service, whose protocol it does not know;
/// `WireGuard`, whose peer's path may hold less than its packets; a link's
/// port, on both of its ends, as each end of a link is on a network the
/// internet reaches into and answers there (Q-274); any TCP port the
/// internet reaches, whose clients' paths may clear the don't-fragment bit
/// -- or one it translates other machines' connections out of, whose
/// replies arrive addressed to it. The
/// resolver's, the clock's and DHCP's questions never need one: each fits a
/// packet many times over.
#[must_use]
pub fn unfragmented(config: &Config) -> Vec<&str> {
    let openings = crate::openings::openings(config);
    config
        .networks
        .iter()
        .map(|network| network.name.value.as_str())
        .filter(|name| {
            !openings.iter().any(|opening| {
                opening.network() == *name
                    && (is_proxied(config, opening)
                        || opening.protocol() == Protocol::Udp
                            && matches!(
                                opening.of(),
                                Of::Service(_) | Of::WireGuard(_) | Of::Link(_)
                            ))
            })
        })
        .filter(|name| !translates_out_of(config, name))
        .collect()
}

/// Whether this machine translates other machines' connections out of the
/// network `name`: a way out a route leads to.
#[must_use]
pub fn translates_out_of(config: &Config, name: &str) -> bool {
    config
        .networks
        .iter()
        .any(|network| network.name.value == name && network.is_way_out())
        && config
            .firewall
            .routes
            .iter()
            .any(|route| route.to.value == name)
}

/// The share of the memory, in per cent, the connection table may take if
/// every entry is used, where the machine carries other machines'
/// connections -- it serves a network, or the internet reaches something of
/// its -- and `None` elsewhere, where the table keeps its fixed size: a
/// sixteenth of a gibibyte machine at the most (measurement 0097).
#[must_use]
pub fn connection_share(config: &Config) -> Option<u8> {
    let serves = config.provides_a_network();
    let reached = crate::openings::openings(config)
        .iter()
        .any(|opening| config.is_exposed(opening.network()));
    (serves || reached).then_some(CONNECTION_SHARE)
}

/// Whether the connection tracker counts what each connection carried and
/// stamps when it began ([`ACCOUNTED`]): on a machine that dials a PPPoE
/// session, whose Network Manager reads the tracker's entries every minute
/// to learn when the line is quiet, and renews the session then rather
/// than when the provider cuts it (roadmap M21.33). Elsewhere the kernel's
/// own, which counts nothing: an entry's counters and stamps are memory
/// nobody reads.
#[must_use]
pub fn accounted(config: &Config) -> bool {
    config.networks.iter().any(Network::dials)
}

/// The kernel's settings [`accounted`] sets to 1: the tracker's counters
/// of each connection's packets and bytes both ways, and its stamp of when
/// each began. Each reaches an entry made after it is set, so the image
/// sets them before anything is connected.
pub const ACCOUNTED: [&str; 2] = [
    "net.netfilter.nf_conntrack_acct",
    "net.netfilter.nf_conntrack_timestamp",
];

/// [`connection_share`]'s share: 6 %, about a sixteenth -- 671,088 entries
/// on a router of 4 GiB, 246 MiB were every one of them taken, and nothing
/// while they are not (measurement 0097).
pub const CONNECTION_SHARE: u8 = 6;

/// What one entry of the connection table takes, in bytes, with its
/// extensions (measurements 0051 and 0097).
pub const CONNECTION_ENTRY: u64 = 384;

/// The bucket heads one page holds, which the kernel rounds the number of
/// buckets up to a multiple of: a 4 KiB page of 8-byte heads, every target
/// being `x86_64` (decision 0039). The buckets are the entries rounded up
/// so.
pub const CONNECTION_BUCKETS_PER_PAGE: u64 = 512;

/// The most entries the table is given, whatever the memory: 4,194,304, a
/// bucket each, 32 MiB of buckets the kernel allocates at once -- far beyond
/// what any line this machine is on carries.
pub const CONNECTION_TABLE_MOST: u32 = 1 << 22;

/// How long an established TCP connection this machine translates
/// ([`translated`]) is remembered idle: two hours and four minutes, the
/// least RFC 5382 (REQ-5) allows a translator, and `OpenWrt`'s own -- longer
/// than TCP's keepalive of two hours, so a connection that keeps itself
/// alive is never forgotten, and an entry of one that went away is gone in
/// hours rather than five days. A timeout object of the ruleset's, set on
/// each such connection as it begins, says it; every other connection --
/// routed between networks, over a link, or to this machine -- keeps the
/// kernel's five days ([`ESTABLISHED_DEFAULT_SECONDS`]), since where the SYN
/// proxy answers the tracker takes up no connection in its middle, and one
/// forgotten would end.
pub const ESTABLISHED_SECONDS: u32 = 7_440;

/// How long the kernel remembers an idle established TCP connection,
/// `nf_conntrack_tcp_timeout_established`'s default: five days, which this
/// machine leaves as it is.
pub const ESTABLISHED_DEFAULT_SECONDS: u32 = 432_000;

#[cfg(test)]
mod tests {
    use super::{
        BOGONS, MARTIANS, RECEIVE_BUFFER, RECEIVE_BUFFER_ASKED, WINDOW_SCALE, bogons,
        handshake_limit, handshake_limits, sized_handshake_limits, threshold, window_scale,
    };

    #[test]
    fn the_window_scale_is_the_least_at_which_the_larger_buffer_fits_sixteen_bits() {
        // Linux's defaults: 6 MiB, 2^22, seven bits beyond sixteen.
        assert_eq!(window_scale(RECEIVE_BUFFER[2], RECEIVE_BUFFER_ASKED), 7);
        assert_eq!(WINDOW_SCALE, 7);
        // Whichever is larger decides: 16 MiB asked of a socket is 9.
        assert_eq!(window_scale(RECEIVE_BUFFER[2], 16 << 20), 9);
        assert_eq!(window_scale(32 << 20, RECEIVE_BUFFER_ASKED), 10);
        // Under 2^16 there is nothing to scale, and none at all is none.
        assert_eq!(window_scale(65_535, 0), 0);
        assert_eq!(window_scale(131_071, 0), 1);
        assert_eq!(window_scale(0, 0), 0);
        // And never past RFC 7323's 14.
        assert_eq!(window_scale(u32::MAX, 0), 14);
    }

    #[test]
    fn the_threshold_keeps_every_proxied_port_s_flood_under_a_sixteenth_of_the_table() {
        // The least table, 131,072 entries.
        assert_eq!(threshold(131_072, 1), 68);
        assert_eq!(threshold(131_072, 2), 34);
        // A router of 4 GiB, 671,088 entries.
        assert_eq!(threshold(671_088, 1), 349);
        // No port is one port's worth; and a great many are one SYN each.
        assert_eq!(threshold(131_072, 0), 68);
        assert_eq!(threshold(131_072, 10_000), 1);
        assert_eq!(threshold(131_072, usize::MAX), 1);
        assert_eq!(threshold(0, 1), 1);
        for entries in [131_072_u64, 167_772, 671_088, 1 << 22] {
            for openings in 1..=68_u64 {
                let held = threshold(entries, usize::try_from(openings).unwrap_or(1)) * 120;
                assert!(
                    held * openings <= entries / 16,
                    "{entries} {openings}: {held}"
                );
            }
        }
    }

    #[test]
    fn each_port_s_limit_is_written_at_the_threshold_of_all_of_them() {
        let limits = [handshake_limit("fibre", 22), handshake_limit("fibre", 443)];
        assert_eq!(
            handshake_limits(131_072, &limits),
            "limit handshakes.fibre.tcp22.least {\n\trate over 34/second\n}\n\
             define handshakes.fibre.tcp22 = \"handshakes.fibre.tcp22.least\"\n\
             limit handshakes.fibre.tcp443.least {\n\trate over 34/second\n}\n\
             define handshakes.fibre.tcp443 = \"handshakes.fibre.tcp443.least\"\n"
        );
        assert_eq!(
            sized_handshake_limits(4_194_304, &limits),
            "limit handshakes.fibre.tcp22 {\n\trate over 1092/second\n}\n\
             redefine handshakes.fibre.tcp22 = \"handshakes.fibre.tcp22\"\n\
             limit handshakes.fibre.tcp443 {\n\trate over 1092/second\n}\n\
             redefine handshakes.fibre.tcp443 = \"handshakes.fibre.tcp443\"\n"
        );
        assert_eq!(handshake_limits(131_072, &[]), "");
        assert_eq!(sized_handshake_limits(131_072, &[]), "");
    }

    #[test]
    fn a_bogon_is_written_as_nftables_writes_an_element() {
        let written = bogons();
        assert_eq!(written.first().map(String::as_str), Some("0.0.0.0/8"));
        assert!(written.contains(&"192.0.0.8".to_owned()), "{written:?}");
        assert!(written.contains(&"224.0.0.0/3".to_owned()), "{written:?}");
        assert_eq!(written.len(), BOGONS.len());
    }

    /// Requirement: a martian is a loopback, multicast, reserved or
    /// broadcast source (RFC 1122 3.2.1.3, RFC 1112 4). Technique: the
    /// derived list against the RFCs' blocks, written out. Oracle: RFC 1122
    /// and RFC 5771.
    #[test]
    fn the_martians_are_the_loopback_and_everything_from_multicast_up() {
        let written: Vec<String> = MARTIANS.iter().map(ToString::to_string).collect();
        assert_eq!(written, ["127.0.0.0/8", "224.0.0.0/3"]);
    }
}
