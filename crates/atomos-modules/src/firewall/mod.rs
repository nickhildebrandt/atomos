// SPDX-License-Identifier: Apache-2.0

//! `firewall` — closed, and then opened in single places.
//!
//! The firewall is **always on**. There is no global switch and no field that
//! turns it off, because a switch is a thing somebody sets once at three in
//! the morning and nobody sees again. What this module writes is the state
//! every atomos machine starts from: nothing comes in, replies to what this
//! machine started do, and nothing crosses between networks.
//!
//! Openings are the other half and they are **single, named and per network**:
//! a port, a protocol, and the one network it may be reached from. Each is
//! written with the reason it exists beside it, in the ruleset, so that
//! somebody reading a running machine's firewall finds out *why* a port is
//! open rather than only that it is.
//!
//! An opening names its network as an **interface name**, which is the logical
//! name the installer binds to a device
//! ([Q-034](../../../docs/QUESTIONS.md)): the rule is complete but for the
//! binding, exactly like the connection profile it goes with.
//!
//! ## What the baseline says, and why each line is in it
//!
//! | | |
//! | --- | --- |
//! | `policy drop` on input and forward | §12: the default is closed, and opening something is an explicit act |
//! | `ct state established,related accept` | A reply to something this machine asked for. nftables needs this said; systems that do it invisibly are systems where nobody knows it is happening |
//! | `ct state invalid drop` | A packet that belongs to no conversation and claims to belong to one |
//! | `iif lo accept` | The machine talking to itself, which is most of what a service does |
//! | `ip saddr { 127.0.0.0/8, 224.0.0.0/3 } drop`, in `early` | The loopback's addresses and multicast from anywhere else: CIS's anti-spoofing rule, which holds whatever sets `route_localnet` -- before the connection tracker, and for what crosses as well |
//! | `fib saddr . mark . iif oif missing drop`, in `early` | Strict reverse-path filtering; loose on a tunnel. Where there are several ways out, what arrives by one is marked for the lookup to ask that one's table (Q-272) |
//! | TCP flags no stack sends, dropped in `early` | A scan's or a flood's, before the tracker looks them up |
//! | `limit name "handshakes.<network>.tcp<port>" notrack`, then `synproxy`, for each TCP opening on a network the internet reaches into, but the backup's endpoint, which one address alone reaches | Under a flood, a handshake answered with a cookie before the tracker keeps anything of it: a flood of forged SYNs fills no table (measurement 0097). Below the threshold, tracked as any other, with every option the client offered. The thresholds are a file `atomos-connection-table` writes for the table it sizes |
//! | `udp dport <port> notrack`, and its answers in `early_output`, for `WireGuard` on a network the internet reaches into | A forged datagram is no entry of the table. Each sender's handshakes are counted by what the datagram carries (`@th,64,32 0x1000000`, an initiation), since no new conversation can be told of an untracked port; `WireGuard`'s own limiter stays behind it |
//! | `ct timeout set "translated"`, in `translation` before each `masquerade`: after the tracker, which a timeout object needs | A connection this machine translates is remembered idle for 2 h 4 min (RFC 5382); every other for the kernel's five days |
//! | `ip saddr @own.<way out> meta mark set <table>`, in `ways_out`, where there are several | What this machine sends from its address on one way out leaves by that one, its address learnt as what arrives asks for it (Q-272) |
//! | `ip saddr @bogons drop`, on a network the internet reaches into | A new conversation from an address no internet sender has (RFC 6890), where this machine's own address is one the internet routes to |
//! | Fragments to this machine dropped before reassembly, where none is needed | On a network where nothing it runs or translates takes one |
//! | `ip daddr @blocked.<feed> … drop`, in `blocked`, and `ip saddr @blocked.<feed> drop` in `screened`, on a machine that forwards for others | A new connection to or from an address a threat feed lists -- abuse.ch Feodo Tracker's botnet controllers, Spamhaus's hijacked netblocks -- dropped, counted, and what a client sends logged at most ten a second (decision 0092). The sets are declared empty and filled by `atomos-feeds-sets`, the loader, in one transaction |
//! | `ip saddr != @countries.<codes> … drop`, in `early`, for a service narrowed to countries | What the internet sends a public service from outside its countries, by DB-IP's database, before the tracker or the SYN proxy hears of it (decision 0092). The set is declared empty and filled from the image's floor of DB-IP's database in the same transaction, by a file the ruleset includes after its table: at every start and every reload, never the whole internet. The loader fills it again from a version believed |
//! | `icmp type echo-request accept`, on a network this machine serves | An echo, which is how a client asks whether the machine that gave it its address is there; counted per client, and never on a network the internet is behind (Q-255). On an end of a link between sites, the other end's echo through it (Q-274) |
//! | `update @<set>.seen { ip saddr }`, and over IPv6 `@<set>.6.seen`, in an opening, after its port | Accepted by recording the sender in a plain set beside its ceiling's: a full set takes no new sender and its ceiling then matches nothing, so the sender is refused rather than let through uncounted. Not on the network the internet reaches into, where forged senders would fill the set and a refusing one would take every public service away |
//! | `ip saddr <subnet>` and `ip6 saddr fe80::/10` in an opening, on a network the internet is behind and does not reach into | An inward service there is accepted from the network's own IPv4 subnet and its link's IPv6 neighbours alone (Q-330): behind a router that translates addresses, IPv4 is shielded and IPv6 often is not, and a machine never relies on somebody else's firewall alone |
//! | `meta skuid "atomos-scand" ip daddr 224.0.0.251 udp dport 5353 update @scans.asked { ip saddr . udp sport }` in `output`, and `udp sport 5353 ip saddr { <the local networks> } ip daddr . udp dport @scans.asked accept` in `input`, each over IPv6 too, on a machine with a desktop session | The answers to the scan service's browse (decision 0224): a responder answers a question from a port of the browse's own by unicast, from its address, to that port (RFC 6762 section 6.7), which the tracker ties to no question sent to a group. Let in for the address and port a question of the service's account went out from -- the account by its name, which nftables reads as a uid from the image's account database as the ruleset loads -- for the browse's window, from port 5353 of the local networks alone. Not by the socket's control group: nftables resolves its path as the ruleset loads, when the service its socket starts has none, and the ruleset would not load |
//! | *no other ICMP rule* | Any other ICMP from outside is not accepted. What an existing conversation needs — a fragmentation notice — is already covered by `related`, which is why this is an absence rather than a rule |
//!
//! ## What crosses between networks
//!
//! The forward chain has the same shape and a second half. Nothing crosses
//! until a route says so, and a route is **one direction**: what comes back
//! comes back as part of a conversation this machine already saw.
//!
//! Two things are written for it, in this order:
//!
//! 1. **The limits**, above the state check, so that they count every packet
//!    rather than the first of each conversation.
//! 2. **The permissions**, one per pair of interfaces and protocol.
//!
//! A route is from a network to a network, and nothing inside a network is
//! told apart (the owner's decision of 2026-12-16): an address or a hardware
//! address there is no boundary a firewall can hold, since any client on the
//! network may take it.
//!
//! And, for a route that leaves through a network somebody else runs, a NAT
//! chain that names the interface rather than an address.
//!
//! ## Everything is limited, and nobody asked for it
//!
//! [§12] says every service is rate limited and that nobody has to switch it
//! on, so every opening this module writes has a ceiling above it — the
//! resolver, the address service, the clock, SSH and every service the operator
//! declared. Three properties make it a limit rather than a nuisance:
//!
//! - **Per client.** A single ceiling that one machine can exhaust is a denial
//!   of service with extra steps, so each guard counts into a set keyed by the
//!   client. Where a client has no address yet — a DHCP discover comes from
//!   `0.0.0.0` — it is counted by its hardware address instead.
//! - **High.** Each number is several times the worst honest burst, and each is
//!   written down here with the reasoning, because a number nobody can argue
//!   with is a number nobody will dare to change.
//! - **Above the state check**, for the reason the forward chain's limits are:
//!   below it, conntrack calls the second query of a client that reused its
//!   source port "established", and the limit would be counting the first
//!   packet of each conversation while calling itself a limit on requests.
//!
//! A route's own rate is separate and stays exactly as declared; nothing
//! invents one for a route that did not ask.
//!
//! ## The network waits for it
//!
//! A ruleset that fails to load must not leave the machine on its networks
//! with nothing in front of it, which is what NetworkManager did before
//! (measurement 0043): on a machine with a network, NetworkManager requires
//! the firewall's unit and starts after it, so that a failure is a machine on
//! no network, saying why on its console.
//!
//! ## It installs what it needs
//!
//! `nftables` is not in anybody's `packages` list and the firewall does not
//! work without it, so this module asks for it (§5a, through
//! [`crate::apt`]). A configuration that never mentions a firewall still gets
//! one, which is what "always on" means.

use std::fmt::Write as _;

use atomos_config::filtering::{self, WINDOW_SCALE};
use atomos_config::layers::Layer;
use atomos_config::openings::{self, Counting, ECHO, Limit, Of, Source};
use atomos_config::schema::Config;
use atomos_config::schema::firewall::{
    AT_ONCE, CONCURRENT, CONNECTION_TABLE, Connections, PER_SECOND, Protocol, Route, TABLE_PROGRAM,
    TABLE_UNIT, Way, network_concurrent_set, network_limit, network_new_set, nft_named_limit,
    peer_attempts_set, route_limit,
};
use atomos_config::schema::networks::{Network, Role};
use atomos_config::schema::units::Rate;
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module, ModuleId, Runs};
use atomos_modulekit::step::Step;
use atomos_yaml::Spanned;

use crate::apt::{self, Request};
use crate::networkmanager;
use crate::systemd::{self, Changed};
use crate::systemfile::{self, SystemFile};

mod proof;

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("firewall");

/// The one file the ruleset lives in.
const RULES: &str = "/etc/nftables.conf";

/// What reads it at boot, which comes with the package.
const UNIT: &str = "nftables.service";

/// What a step says brings the networks up on a machine that has none.
const NO_NETWORK: &str = "none";

/// What the package is called.
const PACKAGE: &str = "nftables";

/// One port, on one network, for one reason.
///
/// Derived here from the whole configuration rather than declared by the
/// module that wants the port, because the ruleset has one writer (§11c); the
/// reason travels with it into the ruleset.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Opening {
    /// The logical network it may be reached from, which is also the interface
    /// name once the hardware is assigned.
    from: String,
    /// `tcp` or `udp`. Nothing else: §12's "everything else is forbidden in
    /// principle" is kept by there being no way to write anything else.
    protocol: Protocol,
    /// The port.
    port: u16,
    /// Why it is open, in a few words, for whoever reads the ruleset on a
    /// running machine.
    because: String,
    /// How much of it one client may have. There is no `None` here: §12 says
    /// every service is rate limited and that nobody has to switch it on.
    flood: Flood,
    /// Whether the SYN proxy answers it on its network's wire
    /// ([`filtering::is_proxied`]).
    proxied: bool,
    /// The one IPv4 address it is accepted from, where it is narrowed to
    /// one: the backup's endpoint, which one peer alone logs in at.
    peer: Option<String>,
    /// The set of the countries it is accepted from, on a network the
    /// internet reaches into, where its service names countries (decision
    /// 0092) -- `countries.at.ch.de` -- and the service's name, which
    /// counts what it drops.
    countries: Option<(String, String)>,
}

/// How one opening's limit is kept: the set that counts its sources, and
/// how an IPv6 sender is counted -- the ruleset's own business -- around the
/// limit the opening carries ([`atomos_config::openings::Limit`]), which
/// is per source, always (§12).
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Flood {
    /// The set that remembers who has been asking, as it is named in the
    /// ruleset.
    set: String,
    /// The limit: what counts as one source, what is counted, the ceiling
    /// and what it counts.
    limit: Limit,
    /// Whether an IPv6 sender is counted by the /64 it is in on every
    /// network, not on the one the internet reaches into alone: for an
    /// opening whose connections each address holds a few of -- the
    /// receiver's, whose socket takes so many from one address -- where one
    /// host's many addresses of its /64 (RFC 8981's temporary ones, or any
    /// it chooses) would be as many clients, each with its share of the
    /// connections.
    by_prefix: bool,
}

/// The state every machine starts from.
///
/// A **template** rather than a string with placeholders and a `replace` chain:
/// what is substituted into it is six blocks of nftables syntax, and a
/// placeholder that nothing fills leaves a word where a rule belongs — the defect
/// [decision 0014](../../../docs/decisions/0014-minijinja-for-templates.md) was
/// written against. Rendered with a strict context, a name nobody set is a build
/// that stops.
///
/// One table, three chains -- and a fourth for address translation on a
/// machine that forwards -- and the sets a route narrows itself to. Nothing in
/// any of them names an address this machine is *handed*: a rule that named a
/// public IP would be stale the moment the address moved, and there would be
/// a window in which it was wrong (master prompt section 12). An address the
/// configuration gives it on a network it runs is as fixed as the
/// configuration, and a client's address is the operator's own -- naming those
/// is the point.
const BASELINE: &str = "\
flush ruleset

table inet atomos {
{{ sets }}{{ browse_sets }}{{ objects }}{{ reputation }}{{ ceiling_sets }}{{ named_limits }}{{ fragments }}\n\tchain early {
\t\t# What is dropped before the connection tracker looks at it, so that a
\t\t# flood of it costs no entry in its table and no lookup: sources no
\t\t# packet has, TCP flags no stack sends, and a source this machine would
\t\t# not answer through the interface it came in on.
\t\ttype filter hook prerouting priority raw; policy accept;
{{ early }}\t}
{{ early_output }}{{ ways_out }}
\tchain input {
\t\ttype filter hook input priority filter; policy drop;
{{ screened }}{{ guards }}
\t\t# A reply to something this machine asked for. nftables has to be
\t\t# told this; systems that do it invisibly are systems where nobody
\t\t# knows it is happening.
\t\tct state established,related accept

\t\t# A packet that belongs to no conversation and says it does.
\t\tct state invalid drop

\t\t# The machine talking to itself, which is most of what a service does
\t\t# -- and the handshake the SYN proxy has checked, handed on to the
\t\t# service as the machine's own. The loopback's addresses from anywhere
\t\t# else were dropped before (early).
\t\tiif lo accept

\t\t# A packet for an address this machine does not have on the interface
\t\t# it came in on. Linux answers for all its addresses on every
\t\t# interface, so without this a guest could reach the resolver on the
\t\t# private network's address through the guests' interface -- past every
\t\t# opening below, which is written by interface. Broadcast stays, because
\t\t# that is how a client without an address asks for one.
{{ arrival }}{{ browse_answers }}
\t\t# Nothing else. No ICMP from outside but an echo on a network this
\t\t# machine serves, and what an existing conversation needs is already
\t\t# covered above.
{{ openings }}\t}

\tchain forward {
\t\ttype filter hook forward priority filter; policy drop;
{{ limits }}
\t\tct state established,related accept
\t\tct state invalid drop
{{ blocked }}
{{ ceilings }}
\t\t# Between networks, nothing -- until a route in the configuration
\t\t# says otherwise, and then only that route.
{{ forwarding }}\t}

\tchain output {
\t\t# Outbound is allowed. What this machine says is its own business;
\t\t# what reaches it is not.
\t\ttype filter hook output priority filter; policy accept;
{{ browse_asked }}\t}
{{ translation }}}
{{ floor }}{{ pods }}";

/// What the baseline expects to be given, and therefore what a step carries.
///
/// One list, used to fill the template, so that a slot in the ruleset and a slot
/// in a step cannot drift apart: one that nothing fills stops the build with its
/// own name in the message.
const SLOTS: &[&str] = &[
    "openings",
    "named_limits",
    "guards",
    "sets",
    "ceiling_sets",
    "limits",
    "ceilings",
    "forwarding",
    "translation",
    "arrival",
    "early",
    "early_output",
    "ways_out",
    "fragments",
    "screened",
    "objects",
    "reputation",
    "blocked",
    "floor",
    "browse_sets",
    "browse_asked",
    "browse_answers",
    "pods",
];

/// How often the kernel collects the scan service's browse's expired
/// elements, in seconds. An expired element matches nothing whenever it is
/// collected; collected every ten seconds, the two sets wake the kernel
/// once in ten seconds each, never every second as its own interval would.
const BROWSE_COLLECTED: usize = 10;

/// The most elements a set of the scan service's browse holds: each the
/// address and port a datagram of queries left from, one at most for each,
/// of which the process's browses send at most
/// `atomos_mdns::browse::QUERIES_A_SECOND` a second, kept until it is
/// collected -- its window and a collection's interval, under two seconds
/// and ten -- and twice that, so that no browse finds its set full.
const BROWSE_HELD: usize = 2 * atomos_mdns::browse::QUERIES_A_SECOND * (BROWSE_COLLECTED + 2);

/// The scan service's browse in the ruleset (decision 0224): its sets, what
/// it asks, and its answers let in.
#[derive(Debug, PartialEq, Eq, Default)]
struct Browse {
    /// The sets of the address and port each browse asked from.
    sets: String,
    /// The output chain's rules that put them there.
    asked: String,
    /// The input chain's rules that let their answers in.
    answers: String,
}

/// The scan service's browse in the ruleset, where the machine `runs` the
/// service (`atomos_config::schema::desktop::scans`); nothing on any other.
///
/// A browse asks the multicast DNS groups from a port of its own, and each
/// responder answers by unicast from its own address to that port (RFC 6762
/// section 6.7): the connection tracker, which saw a question sent to a
/// group, ties no answer to it, so every answer is new to it and the input
/// chain's policy would drop it. As the service asks, the output chain keeps
/// the address and port it asked from, for the browse's window -- a
/// question of the service's account's own, as the kernel names the socket
/// a packet leaves -- and the input chain lets in what comes to that address
/// and port from port 5353 of the local networks, and nothing else.
///
/// The account by its name, which nftables reads as a uid from the
/// machine's own account database as the ruleset loads: the image's, which
/// the desktop's step makes the account in -- no uid the plan would have to
/// know before the account is made. Not by the socket's control group:
/// nftables resolves a group's path to its number as the ruleset loads,
/// where the service, which its socket starts, has none yet -- `cgroupv2
/// path fails`, and the whole ruleset with it -- and a group made again at
/// the service's next start is another number.
fn browse(runs: bool) -> Browse {
    if !runs {
        return Browse::default();
    }
    let account = crate::desktop::SCAN_SERVICE;
    let port = atomos_mdns::browse::PORT;
    let window = atomos_mdns::browse::WINDOW.as_millis();
    let mut browse = Browse::default();
    // IPv4's, then IPv6's: each family's networks and group from the
    // service's own lists, told apart by the family of each one's address.
    for (six, family, kind, suffix) in [
        (false, "ip", "ipv4_addr", ""),
        (true, "ip6", "ipv6_addr", SIXTY_FOUR),
    ] {
        let networks: Vec<String> = atomos_scand::found::LOCAL_NETWORKS
            .iter()
            .filter(|network| network.address().is_ipv6() == six)
            .map(ToString::to_string)
            .collect();
        let groups = atomos_scand::found::MDNS_GROUPS
            .into_iter()
            .filter(|group| group.address().is_ipv6() == six);
        let set = format!("{BROWSE_SET}{suffix}");
        let _ = writeln!(
            browse.sets,
            "\tset {set} {{\n\t\ttype {kind} . inet_service\n\t\tsize {BROWSE_HELD}\n\
             \t\tflags dynamic,timeout\n\t\ttimeout {window}ms\n\t\tgc-interval {BROWSE_COLLECTED}s\n\t}}\n"
        );
        for group in groups {
            let _ = writeln!(
                browse.asked,
                "\t\tmeta skuid \"{account}\" {family} daddr {group} udp dport {port} update \
                 @{set} {{ {family} saddr . udp sport }}"
            );
        }
        let _ = writeln!(
            browse.answers,
            "\t\tudp sport {port} {family} saddr {{ {} }} {family} daddr . udp dport @{set} accept",
            networks.join(", ")
        );
    }
    browse.sets.insert_str(
        0,
        "\t# The address and port each browse of the scan service asked the\n\
         \t# local networks from, by multicast DNS, kept for its window\n\
         \t# (decision 0224).\n",
    );
    browse.asked.insert_str(
        0,
        "\t\t# The scan service's browse, asked from a port of its own: where\n\
         \t\t# its answers come back to.\n",
    );
    browse.answers.insert_str(
        0,
        "\n\t\t# The answers to the scan service's browse, each by unicast from a\n\
         \t\t# responder of the local networks to the port the browse asked from\n\
         \t\t# (RFC 6762 section 6.7), which the tracker ties to no question sent\n\
         \t\t# to a group (decision 0224).\n",
    );
    browse
}

/// The sets of the scan service's browse, by name: IPv4's, and IPv6's with
/// the suffix every set of IPv6 has.
const BROWSE_SET: &str = "scans.asked";

/// Where the image sizes the connection table and says how long it keeps
/// what (measurements 0051 and 0097).
const TABLE_SETTINGS: &str = "/etc/sysctl.d/80-atomos-connections.conf";

/// And where it has the table's module loaded before the settings are
/// applied: a setting of a module not loaded yet is no setting, and the
/// ruleset would load it only later.
const TABLE_MODULE: &str = "/etc/modules-load.d/atomos-conntrack.conf";

/// Where the image carries the share of the memory the table may take, on a
/// machine that carries other machines' connections: [`TABLE_UNIT`] works
/// the size out of it and the memory at every start
/// (`atomos_connection_table::SHARE` names it).
pub const CONNECTION_SHARE: &str = "/etc/atomos/connection-share";

/// Where the size such a machine's table has is written for
/// `systemd-sysctl`: by the build for the least table, and again by
/// [`TABLE_UNIT`] at every start for the table it sizes
/// (`atomos_connection_table::SETTINGS` names it).
pub const TABLE_SIZED: &str = "/etc/sysctl.d/81-atomos-connection-table.conf";

/// How long sizing the table may take: two files written.
const TABLE_LIMIT: &str = "30s";

/// What a step says of a table whose size is fixed: a machine that carries
/// no other machine's connections.
const FIXED: &str = "fixed";

/// The connection table, sized by the image: on a machine that carries other
/// machines' connections a share of its memory, which [`TABLE_UNIT`] works
/// out at every start ([`table_sized`]), and elsewhere the fixed size every
/// client's ceiling is a sixteenth of (Q-156, Q-196, measurements 0051 and
/// 0097) -- followed by what the tracker is told beside it, `tracking`
/// ([`tracking`]).
fn sized(build: &mut Build<'_>, connections: &str, tracking: &str) -> Result<(), Error> {
    systemfile::install(
        build.image,
        &SystemFile {
            path: TABLE_MODULE.to_owned(),
            contents: "nf_conntrack\n".to_owned(),
            because: "the connection table is the image's to size, before anything is \
                      connected"
                .to_owned(),
        },
    )?;
    let mut settings = String::new();
    if connections == FIXED {
        let _ = writeln!(
            settings,
            "net.netfilter.nf_conntrack_max = {CONNECTION_TABLE}\n\
             net.netfilter.nf_conntrack_buckets = {CONNECTION_TABLE}"
        );
    } else {
        let share: u8 = connections.parse().map_err(|_| Error::Unsupported {
            module: ID,
            problem: format!(
                "a step whose connection table is {connections:?}: neither fixed nor a share of \
                 the memory in per cent"
            ),
        })?;
        systemfile::install(
            build.image,
            &SystemFile {
                path: CONNECTION_SHARE.to_owned(),
                contents: format!(
                    "# The share of the memory, in per cent, the connection table may take,\n\
                     # which atomos-connection-table sizes it by at every start (measurement\n\
                     # 0097).\n\
                     {share}\n"
                ),
                because: "this machine carries other machines' connections, and how much \
                          memory it has only the machine knows"
                    .to_owned(),
            },
        )?;
        table_sized(build)?;
    }
    settings.push_str(tracking);
    if settings.is_empty() {
        return Ok(());
    }
    systemfile::install(
        build.image,
        &SystemFile {
            path: TABLE_SETTINGS.to_owned(),
            contents: settings,
            because: "the connection table's size, which every client's ceiling is a share of, \
                      and how the SYN proxy has it track (measurements 0051 and 0097)"
                .to_owned(),
        },
    )
}

/// A machine's table sized at every start by a unit of its own,
/// [`TABLE_UNIT`], of the share the image carries and the memory the
/// kernel counts: written to [`TABLE_SIZED`] before `systemd-sysctl` applies
/// it, and the SYN proxy's thresholds of it to the file the ruleset includes
/// ([`filtering::HANDSHAKE_LIMITS`]) before the ruleset loads -- each a file
/// the build writes for the least table, which the machine keeps where the
/// unit fails. Root's ([`systemd::Root::Sizing`]): both files are root's,
/// written in place, the two paths it may write, and it asks no capability
/// and no network. The kernel's tables are `systemd-sysctl`'s to set, as
/// every other of the image's settings are, and never a program's that sees
/// `/proc/sys`: `ProcSubset=pid` shows the unit none of it.
fn table_sized(build: &mut Build<'_>) -> Result<(), Error> {
    systemfile::install(
        build.image,
        &SystemFile {
            path: TABLE_SIZED.to_owned(),
            contents: format!(
                "# The connection table's least size, which atomos-connection-table writes\n\
                 # again at every start for the table it sizes (measurement 0097).\n\
                 net.netfilter.nf_conntrack_max = {CONNECTION_TABLE}\n\
                 net.netfilter.nf_conntrack_buckets = {CONNECTION_TABLE}\n"
            ),
            because: "the connection table's least size, which this machine sizes again for \
                      its memory"
                .to_owned(),
        },
    )?;
    let mut service = systemd::Service::new(
        TABLE_UNIT.trim_end_matches(".service"),
        "Size the connection table for the machine's memory",
    )
    .running(&[TABLE_PROGRAM])
    .in_layer(Layer::Network)
    .wanted_by("sysinit.target");
    service.kind = systemd::Kind::Standing;
    service.restart = systemd::Restart::Never;
    service.early = true;
    service.user = systemd::User::Root(systemd::Root::Sizing);
    // The thresholds where the image proxies a port: `-`, as one that
    // proxies none carries none.
    service.writable = vec![
        TABLE_SIZED.to_owned(),
        format!("-{}", filtering::HANDSHAKE_LIMITS),
    ];
    service.before = vec!["systemd-sysctl.service".to_owned(), UNIT.to_owned()];
    service.limits.time = Some(TABLE_LIMIT.to_owned());
    systemd::install(build.image, ID, &service)
}

/// The sets the ceilings count in: each client's forwarded connections, and
/// its new ones a second -- everyone's, and each network's that says its own.
fn ceiling_sets(config: &Config) -> String {
    let mut out = String::new();
    let mut set = |name: &str, counted: &str, timeout: bool| {
        let _ = writeln!(out, "\t# {counted}");
        let _ = writeln!(out, "\tset {name} {{");
        let _ = writeln!(out, "\t\ttype ipv4_addr");
        let _ = writeln!(out, "\t\tsize 65535");
        if timeout {
            out.push_str(&NEW_KEPT.lines());
        } else {
            let _ = writeln!(out, "\t\tflags dynamic");
        }
        let _ = writeln!(out, "\t}}");
    };
    set(
        "atomos_concurrent",
        "Each client's forwarded connections, counted (Q-156).",
        false,
    );
    set(
        "atomos_new",
        "Each client's new forwarded connections, a second.",
        true,
    );
    for network in &config.networks {
        let Some(connections) = &network.connections else {
            continue;
        };
        let name = &network.name.value;
        if connections.value.concurrent.is_some() {
            set(
                &network_concurrent_set(name),
                &format!("Each client of {name}: its forwarded connections, counted."),
                false,
            );
        }
        if connections.value.new.is_some() {
            set(
                &network_new_set(name),
                &format!("Each client of {name}: its new forwarded connections, a second."),
                true,
            );
        }
    }
    // Each client of a network whose clients are kept apart that sent
    // another what nothing lets through (Q-492), for ten minutes after the
    // last time: a lateral-movement signal, for the monitoring to read.
    for network in config
        .networks
        .iter()
        .filter(|network| network.keeps_clients_apart())
    {
        let name = &network.name.value;
        let _ = writeln!(
            out,
            "\t# Each client of {name} that sent another what nothing lets through.\n\
             \tset {} {{\n\t\ttype ipv4_addr\n\t\tsize 65535\n{}\t}}",
            peer_attempts_set(name),
            IDLE.lines()
        );
    }
    out
}

/// What each client may have forwarded (Q-156, Q-196, measurement 0051):
/// connections at once -- a sixteenth of the table, so that no one client
/// fills it -- and new ones a second, where a page opens a hundred at once;
/// a network's own for its clients where it says (roadmap M5.64), and
/// everyone's for every other client. A client is told apart from another
/// by its address, and a network's from another's by the interface it
/// arrives on -- its own, and the tunnel beside it.
fn ceilings(config: &Config) -> String {
    type Part = fn(&Connections) -> Option<u32>;
    let own = |part: Part| -> Vec<(&Network, u32)> {
        config
            .networks
            .iter()
            .filter_map(|network| Some((network, part(&network.connections.as_ref()?.value)?)))
            .collect()
    };
    let concurrent = own(|connections| connections.concurrent.as_ref().map(|n| n.value));
    let per_second = own(Connections::new_a_second);
    let on = |network: &Network| interfaces(config, &[network]);
    let mut out = String::new();
    for (network, n) in &concurrent {
        let name = &network.name.value;
        let _ = writeln!(
            out,
            "\t\t# Each client of {name}: {n} forwarded connections at once.\n\
             \t\tct state new iifname {} add @{} {{ ip saddr ct count over {n} }} counter drop",
            on(network),
            network_concurrent_set(name)
        );
    }
    for (network, n) in &per_second {
        let name = &network.name.value;
        let _ = writeln!(
            out,
            "\t\t# Each client of {name}: {n} new forwarded connections a second.\n\
             \t\tct state new iifname {} add @{} {{ ip saddr limit rate over {n}/second burst {} \
             packets }} counter drop",
            on(network),
            network_new_set(name),
            Connections::at_once(*n)
        );
    }
    // Everyone's ceiling holds nobody a network gives its own.
    let except = |own: &[(&Network, u32)]| -> String {
        if own.is_empty() {
            return String::new();
        }
        let networks: Vec<&Network> = own.iter().map(|(network, _)| *network).collect();
        format!(" iifname != {}", interfaces(config, &networks))
    };
    let who = if concurrent.is_empty() && per_second.is_empty() {
        "Every client"
    } else {
        "Every client no network gives its own"
    };
    let _ = writeln!(
        out,
        "\t\t# {who}: {CONCURRENT} forwarded connections at once, a sixteenth of the\n\
         \t\t# connection table, and {PER_SECOND} new ones a second, {AT_ONCE} at once.\n\
         \t\tct state new{} add @atomos_concurrent {{ ip saddr ct count over {CONCURRENT} }} \
         counter drop\n\
         \t\tct state new{} add @atomos_new {{ ip saddr limit rate over {PER_SECOND}/second burst \
         {AT_ONCE} packets }} counter drop",
        except(&concurrent),
        except(&per_second)
    );
    out
}

/// The interfaces `networks` are on this machine, as `nft list ruleset`
/// prints a match on them: one bare, several as a set, each once in the
/// order the networks name them.
fn interfaces(config: &Config, networks: &[&Network]) -> String {
    let mut named: Vec<String> = Vec::new();
    for network in networks {
        for device in devices(config, &network.name.value) {
            once(&mut named, format!("\"{}\"", device.name));
        }
    }
    match named.as_slice() {
        [one] => one.clone(),
        several => format!("{{ {} }}", several.join(", ")),
    }
}

/// The module.
#[derive(Debug)]
pub struct Firewall;

impl Module for Firewall {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        // The conventions it writes through have to be registered, or the
        // declaration that this module calls them is only a comment. Where its
        // steps run is worked out from what they read and write (Q-106).
        &[apt::ID, systemd::ID]
    }

    /// nftables' unit, which this module enables itself.
    fn package_units(&self) -> &'static [&'static str] {
        &[UNIT]
    }

    /// `atomos-connection-table`, root's alone to run, as its unit runs it
    /// as root.
    fn programs(&self) -> &'static [Runs] {
        &[Runs {
            program: &atomos_programs::CONNECTION_TABLE,
            mode: 0o700,
        }]
    }

    /// For a machine that carries other machines' connections, whose
    /// connection table it sizes by its memory at every start (measurement
    /// 0097).
    fn runs(&self, config: &Config, _: &atomos_programs::Program) -> bool {
        filtering::connection_share(config).is_some()
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        // One step, always, whatever the configuration says. There is no
        // field here and no way to ask for no firewall: a machine without one
        // is not a machine this project builds. Nor is it declared anywhere:
        // the step is made of the routes, the services and the networks
        // together, and no one line asked for it.
        let openings = openings(config);
        let crossings = config.firewall.routes.len();
        let summary = match (openings.len(), crossings) {
            (0, 0) => "Configure firewall (nftables): deny everything".to_owned(),
            (open, 0) => format!(
                "Configure firewall (nftables): deny by default, {}",
                counted(open, "opening")
            ),
            (open, across) => format!(
                "Configure firewall (nftables): deny by default, {}, {}",
                counted(open, "opening"),
                counted(across, "forwarding route")
            ),
        };

        let browse = browse(atomos_config::schema::desktop::scans(config));
        let step = systemd::Failed::carried(
            apt::installing(Step::new(ID, summary, crate::limits::INSTALLS), [PACKAGE]),
            config,
        )
        .with("early", early(config))
        .with("early_output", early_output(config))
        .with("ways_out", ways_out(config))
        .with("fragments", fragments(config))
        .with("screened", screened(config))
        .with("objects", objects(config))
        .with("reputation", reputation(config))
        .with("floor", floor(config))
        .with("pods", pods(config))
        .with("blocked", blocked(config))
        .with("handshakes", handshakes(config))
        .with(
            "connections",
            filtering::connection_share(config)
                .map_or_else(|| FIXED.to_owned(), |share| share.to_string()),
        )
        .with("tracking", tracking(config))
        .with("arrival", arrival(config))
        .with("browse_sets", browse.sets)
        .with("browse_asked", browse.asked)
        .with("browse_answers", browse.answers)
        .with("openings", written(config, &openings))
        .with("guards", guards(config, &openings))
        .with("sets", sets(config, &openings))
        .with("ceiling_sets", ceiling_sets(config))
        .with("ceilings", ceilings(config))
        .with("named_limits", named_limits(config))
        .with("limits", limits(config))
        .with("forwarding", forwarding(config))
        .with("translation", translation(config))
        // What brings the networks up, which waits for the firewall:
        // NetworkManager, on a machine that has a network at all.
        .with(
            "network",
            if config.networks.is_empty() {
                NO_NETWORK
            } else {
                networkmanager::UNIT
            },
        );
        // The proof before the version (roadmap M21.24, decision 0309): the
        // ruleset this step writes, read as the kernel will load it and held
        // to the plan's isolation and the administrators' way in, before a
        // plan with it exists -- so that validating refuses what building
        // would.
        proof::proved(config, &step)?;
        Ok(vec![step])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let rendered = rendered(step)?;

        apt::install(build, &Request::of([PACKAGE])?)?;

        systemfile::install(
            build.image,
            &SystemFile {
                path: RULES.to_owned(),
                contents: rendered,
                because: "§12: the firewall is always on".to_owned(),
            },
        )?;

        let connections = step
            .inputs
            .get("connections")
            .ok_or_else(|| Error::Unsupported {
                module: ID,
                problem: "a step that does not say how the connection table is sized -- not even \
                          that it is fixed, which is what the planner produces for a machine that \
                          carries no other machine's connections"
                    .to_owned(),
            })?;
        let tracking = step
            .inputs
            .get("tracking")
            .ok_or_else(|| Error::Unsupported {
                module: ID,
                problem: "a step that does not say what the connection tracker is told beside its \
                      table's size -- not even nothing"
                    .to_owned(),
            })?;
        sized(build, connections, tracking)?;
        let handshakes = step
            .inputs
            .get("handshakes")
            .ok_or_else(|| Error::Unsupported {
                module: ID,
                problem: "a step that does not say the SYN proxy's thresholds -- not even that no \
                          port is proxied"
                    .to_owned(),
            })?;
        if !handshakes.is_empty() {
            systemfile::install(
                build.image,
                &SystemFile {
                    path: filtering::HANDSHAKE_LIMITS.to_owned(),
                    contents: format!(
                        "# The SYN proxy's thresholds for the least table, {CONNECTION_TABLE}\n\
                         # entries, which atomos-connection-table writes again at every start\n\
                         # for the table it sizes (measurement 0097).\n{handshakes}"
                    ),
                    because: "the SYN proxy's thresholds, of the table this machine sizes"
                        .to_owned(),
                },
            )?;
        }

        // The unit is the package's; whether it starts is ours. A version
        // whose ruleset does not load is one with nothing in front of it
        // (Q-383).
        systemd::presets::enable(build.image, ID, UNIT)?;
        systemd::boot_critical(build.image, ID, UNIT, systemd::Failed::declared(step)?)?;
        // The ruleset stands in the network's layer (decision 0152).
        systemd::place(build.image, UNIT, Layer::Network)?;

        // And the network waits for it, and does not come up without it: a
        // ruleset that fails to load leaves the machine on no network, rather
        // than on every network with nothing in front of it (measurement
        // 0043).
        let network = step
            .inputs
            .get("network")
            .ok_or_else(|| Error::Unsupported {
                module: ID,
                problem: "a step that does not say what brings the networks up -- not even that \
                      nothing does, which is what the planner produces for a machine with none"
                    .to_owned(),
            })?;
        if network == NO_NETWORK {
            return Ok(());
        }
        held_back_by_the_ruleset(build, network)
    }
}

/// `network`, the unit that brings the networks up, waiting for the
/// ruleset, and not coming up without it.
fn held_back_by_the_ruleset(build: &mut Build<'_>, network: &str) -> Result<(), Error> {
    systemd::change(
        build.image,
        &Changed {
            unit: network,
            slice: None,
            name: "20-atomos-firewall",
            because: &[
                "The firewall is always on (§12): the networks come up once the ruleset",
                "is loaded, and not at all when it fails to load.",
            ],
            description: None,
            requires: &[UNIT],
            after: &[UNIT],
            start: &[],
            then: &[],
            credentials: &[],
            environment: &[],
            groups: &[],
            bound_to: &[],
            wants: &[],
            part_of: &[],
            start_before: &[],
            reloaded: &[],
        },
    )
}

/// The ruleset `step` writes, rendered from its slots: what `run` installs
/// and what the proof reads ([`proof`]), one text.
fn rendered(step: &Step) -> Result<String, Error> {
    // Every slot, by name, and a missing one is a refusal rather than an
    // empty string: "nothing is open" is a step that says so, and a step
    // that says nothing at all is a planner that changed under this module.
    let mut context = atomos_template::Context::new();
    for slot in SLOTS {
        let Some(filled) = step.inputs.get(*slot) else {
            return Err(Error::Unsupported {
                module: ID,
                problem: format!(
                    "a step with no {slot} in it -- not even none of them, which is what the \
                     planner produces for a machine that opens nothing"
                ),
            });
        };
        context.set(*slot, filled.clone());
    }
    ruleset(BASELINE, &context)
}

/// The ruleset, rendered.
///
/// A function rather than two lines inside `run` so that the failure has a test:
/// what a rendering error becomes is this module's problem with the reason in it,
/// and a §6 message nobody has ever produced is a message nobody has read.
fn ruleset(template: &str, context: &atomos_template::Context) -> Result<String, Error> {
    atomos_template::render(RULES, template, context).map_err(|source| Error::Unsupported {
        module: ID,
        problem: format!(
            "the ruleset could not be rendered: {}",
            atomos_error::said(&source)
        ),
    })
}

/// What the connection tracker is told beside its table's size (`tracking`
/// in the step): where the SYN proxy answers, what it needs -- no connection
/// taken up in its middle (`nf_conntrack_tcp_loose`), or the client's answer
/// to the proxy's cookie would be taken for one rather than handed to the
/// proxy as the stranger it is; timestamps, which carry the options the
/// cookie encodes; and the receive buffers the window scale it announces is
/// derived from ([`WINDOW_SCALE`]). Elsewhere the kernel's own: a connection
/// forgotten there is taken up again by its next packet. How long an idle
/// connection is remembered is the kernel's five days everywhere, but for
/// what this machine translates ([`timeouts`]).
fn tracking(config: &Config) -> String {
    if filtering::proxied(config).is_empty() {
        return String::new();
    }
    let [least, first, most] = filtering::RECEIVE_BUFFER;
    format!(
        "net.netfilter.nf_conntrack_tcp_loose = 0\n\
         net.ipv4.tcp_timestamps = 1\n\
         net.ipv4.tcp_rmem = {least} {first} {most}\n\
         net.core.rmem_max = {}\n",
        filtering::RECEIVE_BUFFER_ASKED
    )
}

/// The TCP flag combinations no stack sends, each a mask and what under it
/// gives the packet away: no flag at all, a handshake that also ends or
/// resets, an end that also resets, and an end, a push or urgent data
/// without the acknowledgement every segment after the first carries
/// (RFC 9293, 3.10.7.4). The scans of nmap's `-sN`, `-sF` and `-sX` among
/// them; conntrack calls each invalid too, but only once it has looked it
/// up, and a packet the SYN proxy keeps from it is never looked up.
const NO_STACK_SENDS: &[(&str, &str)] = &[
    ("fin|syn|rst|psh|ack|urg", "0x0"),
    ("fin|syn", "fin|syn"),
    ("syn|rst", "syn|rst"),
    ("fin|rst", "fin|rst"),
    ("fin|ack", "fin"),
    ("psh|ack", "psh"),
    ("urg|ack", "urg"),
];

/// What a SYN is, exactly, under the flags that decide a handshake: neither
/// an end, a reset nor an acknowledgement -- ECN's two flags beside it left
/// as they are, which a client that offers ECN sets.
const ONLY_SYN: &str = "tcp flags & (fin|syn|rst|ack) == syn";

/// What the timeout object of the connections this machine translates is
/// named in the ruleset ([`filtering::ESTABLISHED_SECONDS`]).
const TRANSLATED: &str = "translated";

/// What the set of this machine's own addresses on a way out of several is
/// named, before the way out's name: learnt as what arrives asks for them,
/// and what a packet it sends from one is marked by ([`ways_out`]).
const OWN: &str = "own";

/// How long an address of this machine's on a way out is remembered once
/// nothing asks for it: as long as the tracker remembers an idle connection
/// to it, the kernel's five days -- whatever is still answered from it.
const OWN_KEPT: Expiry = Expiry(5 * 24 * 60 * 60);

/// How long an element of a set is kept after it was last added or
/// updated, in seconds: a set of the kind `dynamic,timeout`, whose
/// expired elements match nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Expiry(u32);

impl Expiry {
    /// The set's lines that say so: its flags, its timeout, and how often
    /// the kernel collects what expired -- a tenth of the timeout. The
    /// kernel's own interval is a second for every set, whatever its
    /// timeout: a router with two dozen of them woke for them two dozen
    /// times a second, idle, and an emulated one aged at a fifth of its
    /// pace (the long run at ea0d39c0). Collected less often, an expired
    /// element holds its place a tenth of the timeout longer at most,
    /// which a set filled by live senders -- the flood it is there for --
    /// does not notice: it refuses as it did.
    fn lines(self) -> String {
        format!(
            "\t\tflags dynamic,timeout\n\t\ttimeout {}\n\t\tgc-interval {}\n",
            nft_time(self.0),
            nft_time((self.0 / 10).max(1))
        )
    }
}

/// `seconds` in the largest unit nftables reads that holds it whole: `5d`,
/// `12h`, `10m`, `6s`.
fn nft_time(seconds: u32) -> String {
    [(86_400, 'd'), (3_600, 'h'), (60, 'm')]
        .into_iter()
        .find(|(unit, _)| seconds >= *unit && seconds.is_multiple_of(*unit))
        .map_or_else(
            || format!("{seconds}s"),
            |(unit, name)| format!("{}{name}", seconds / unit),
        )
}

/// Each way out of several, by its name, with its routing table: the mark
/// the firewall gives what is its own (Q-272).
fn places(config: &Config) -> Vec<(&str, u32)> {
    config
        .ways_out()
        .into_iter()
        .filter_map(|network| Some((network.name.value.as_str(), network.route_table()?)))
        .collect()
}

/// `names` as an nftables set of interface names, `{ "a", "b" }`.
fn named(names: &[&str]) -> String {
    let quoted: Vec<String> = names.iter().map(|name| format!("\"{name}\"")).collect();
    format!("{{ {} }}", quoted.join(", "))
}

/// The early chain, before the connection tracker (`early` in the
/// baseline): sources no packet has, TCP flags no stack sends, reverse-path
/// filtering -- by the table of the way out a packet arrived by, where there
/// are several -- the first half of the SYN proxy, where a SYN to a port it
/// answers above the port's threshold is kept from the tracker, which would
/// otherwise make an entry for every one of a flood; `WireGuard`'s ports on
/// a network the internet reaches into, kept from it as well; and the
/// timeout of a connection this machine translates, set as it begins.
fn early(config: &Config) -> String {
    let mut out = String::from("\t\t# The machine talking to itself.\n\t\tiif lo accept\n\n");
    let _ = writeln!(
        out,
        "\t\t# Sources no packet has but on the loopback; and the unspecified\n\
         \t\t# one, but from a client without an address that asks for one.\n\
         \t\tip saddr {{ {} }} counter drop\n\
         \t\tip saddr 0.0.0.0/8 ip daddr != {{ {} }} counter drop\n",
        filtering::MARTIANS.join(", "),
        filtering::UNSPECIFIED_SOURCE_TO.join(", ")
    );
    let _ = writeln!(out, "\t\t# TCP flags no stack sends.");
    for (mask, value) in NO_STACK_SENDS {
        let _ = writeln!(out, "\t\ttcp flags & ({mask}) == {value} counter drop");
    }
    out.push_str(&reverse_paths(config));
    out.push_str(&narrowed(config));
    let proxied = filtering::proxied(config);
    if !proxied.is_empty() {
        let _ = writeln!(
            out,
            "\n\t\t# A SYN, to a port the SYN proxy answers, from a network the internet\n\
             \t\t# reaches into, once they come faster than the port's threshold: kept\n\
             \t\t# from the tracker until its sender has answered the proxy's cookie.\n\
             \t\t# Below it, a SYN is tracked as any other, with every option its\n\
             \t\t# client offered. Each port's threshold is a named limit of\n\
             \t\t# {}, which atomos-connection-table writes\n\
             \t\t# at every start for the table it sizes, so that a flood below\n\
             \t\t# every threshold holds at most a {}th of the table, for {} s each\n\
             \t\t# entry. Only a SYN for an address of the network it came in on: one\n\
             \t\t# for another is tracked, and dropped as it arrives, flood or not.",
            filtering::HANDSHAKE_LIMITS,
            filtering::FLOOD_SHARE,
            filtering::HANDSHAKE_SECONDS
        );
    }
    for opening in &proxied {
        let _ = writeln!(
            out,
            "\t\tiifname \"{}\" meta nfproto ipv4 tcp dport {} {ONLY_SYN} fib daddr . iif type \
             local limit name \"{}\" notrack",
            opening.network, opening.port, opening.limit
        );
    }
    let untracked = filtering::untracked(config);
    if !untracked.is_empty() {
        let _ = writeln!(
            out,
            "\n\t\t# WireGuard, on a network the internet reaches into: kept from the\n\
             \t\t# tracker, so that a forged datagram is no entry of its table.\n\
             \t\t# WireGuard limits each sender's handshakes itself."
        );
    }
    for port in &untracked {
        let _ = writeln!(
            out,
            "\t\tiifname \"{}\" udp dport {} fib daddr . iif type local notrack\t# {}",
            port.network, port.port, port.because
        );
    }
    out
}

/// The early chain's reverse-path filtering: strict on every interface but
/// a tunnel, whose peers are routed asymmetrically by nature, and loose
/// there -- and, where there are several ways out, what arrives by one is
/// asked of that one's table, by the mark its rules ask it by, and the mark
/// taken off again (Q-272): the lookup of a sender on the internet finds
/// the way out the packet came by, not only the first, whose default
/// `main`'s would be.
fn reverse_paths(config: &Config) -> String {
    let mut out = String::new();
    let places = places(config);
    if !places.is_empty() {
        let ways: Vec<&str> = places.iter().map(|(name, _)| *name).collect();
        let marks: Vec<String> = places
            .iter()
            .map(|(name, table)| format!("\"{name}\" : {table}"))
            .collect();
        let _ = writeln!(
            out,
            "\n\t\t# Several ways out: what arrives by one is marked as its own, for\n\
             \t\t# the check below to ask its table.\n\
             \t\tiifname {} meta mark set iifname map {{ {} }}",
            named(&ways),
            marks.join(", ")
        );
    }
    let tunnels = config.tunnels();
    let (strict, loose) = if tunnels.is_empty() {
        (String::new(), None)
    } else {
        let tunnels: Vec<&str> = tunnels.iter().map(String::as_str).collect();
        let named = named(&tunnels);
        (
            format!("iifname != {named} "),
            Some(format!("iifname {named} ")),
        )
    };
    // A member of a cluster: a pod's frame bridged to another pod on this
    // machine is shown with the pod's own interface (`br_netfilter`), which
    // no route leads back through (docs/modules/firewall.md, bridged
    // frames). There the source is held to this member's own pods'
    // addresses instead -- never the whole pods' range, which would let a
    // pod send as another member's pod (the security review of 2026-12-21).
    // What a pod sends up through the bridge is held by the strict check
    // below: another member's subnet routes by the pods' tunnel.
    let strict = if config.cluster.is_some() {
        let _ = writeln!(
            out,
            "\n\t\t# A pod's own interface, which a frame bridged from it to another pod\n\
             \t\t# arrives by: no route leads back through it, so its source is held\n\
             \t\t# to this member's own pods' addresses rather than to the routes --\n\
             \t\t# not another member's pods', nor any other (decision 0148).\n\
             \t\tiifname \"{PODS_PREFIX}*\" ip saddr != @{PODS_OWN} counter drop"
        );
        format!("{strict}iifname != \"{PODS_PREFIX}*\" ")
    } else {
        strict
    };
    let _ = writeln!(
        out,
        "\n\t\t# A source this machine would not answer through the interface the\n\
         \t\t# packet came in on: strict reverse-path filtering. The unspecified\n\
         \t\t# source, a client asking for an address, the kernel's lookup lets\n\
         \t\t# through itself.\n\
         \t\t{strict}meta nfproto ipv4 fib saddr . mark . iif oif missing counter drop"
    );
    if let Some(loose) = loose {
        let _ = writeln!(
            out,
            "\t\t# A tunnel's peers are routed asymmetrically by its nature: there, a\n\
             \t\t# source no route at all leads to.\n\
             \t\t{loose}meta nfproto ipv4 fib saddr oif missing counter drop"
        );
    }
    if !places.is_empty() {
        let _ = writeln!(out, "\t\tmeta mark set 0");
    }
    out
}

/// The chain before the kernel reassembles fragments, where any are dropped
/// (`fragments` in the baseline): a fragment addressed to this machine on a
/// network where nothing it runs or translates needs one
/// ([`filtering::unfragmented`]), before reassembly holds it in memory for
/// half a minute waiting for the rest. Nothing on a machine where every
/// network may need one.
fn fragments(config: &Config) -> String {
    let unfragmented = filtering::unfragmented(config);
    if unfragmented.is_empty() {
        return String::new();
    }
    format!(
        "\n\tchain fragments {{\n\
         \t\t# Before the kernel reassembles fragments, which it does at -400:\n\
         \t\t# one addressed to this machine on a network where nothing it runs\n\
         \t\t# or translates needs one.\n\
         \t\ttype filter hook prerouting priority -450; policy accept;\n\
         \t\tiifname {} ip frag-off & 0x3fff != 0 fib daddr type local counter drop\n\
         \t}}\n",
        named(&unfragmented)
    )
}

/// The chain before the connection tracker of what this machine sends
/// (`early_output` in the baseline): the answers of a `WireGuard` port the
/// early chain keeps from the tracker. None where there is no such port.
fn early_output(config: &Config) -> String {
    let untracked = filtering::untracked(config);
    if untracked.is_empty() {
        return String::new();
    }
    let mut out = String::from(
        "\n\tchain early_output {\n\
         \t\t# What this machine sends, before the connection tracker looks at it.\n\
         \t\ttype filter hook output priority raw; policy accept;\n",
    );
    for port in untracked {
        let _ = writeln!(
            out,
            "\t\toifname \"{}\" udp sport {} notrack\t# {}",
            port.network, port.port, port.because
        );
    }
    out.push_str("\t}\n");
    out
}

/// The chain that routes what this machine sends from its address on one
/// of several ways out by that one (`ways_out` in the baseline, Q-272): an
/// answer leaves by the way out its question arrived by, whichever is first
/// -- the SYN proxy's, the kernel's own and an untracked one alike, as all
/// carry the address. Marked with the way out's table, which its rules then
/// ask, and routed again. None with one way out, whose routes are `main`'s.
fn ways_out(config: &Config) -> String {
    let places = places(config);
    if places.is_empty() {
        return String::new();
    }
    let mut out = String::from(
        "\n\tchain ways_out {\n\
         \t\t# What this machine sends from its address on one of its ways out\n\
         \t\t# leaves by that one: an answer by the way its question came.\n\
         \t\ttype route hook output priority mangle; policy accept;\n",
    );
    for (name, table) in places {
        let _ = writeln!(out, "\t\tip saddr @{OWN}.{name} meta mark set {table}");
    }
    out.push_str("\t}\n");
    out
}

/// What the input chain does before it counts anything (`screened` in the
/// baseline): where there are several ways out, this machine's address on
/// each learnt from what arrives asking for it ([`ways_out`]); on each
/// network the internet reaches into, a new conversation from a bogon to an
/// address of this machine's the internet routes to dropped; a new one
/// from an address a threat feed lists, on a machine that forwards for
/// others (decision 0092); and the SYN proxy's second half -- the handshake answered with a cookie, and its
/// sender's answer checked.
fn screened(config: &Config) -> String {
    let mut out = String::new();
    let places = places(config);
    if !places.is_empty() {
        let _ = writeln!(
            out,
            "\n\t\t# This machine's address on each of its ways out, as what arrives by\n\
             \t\t# one asks for it: what it sends from there leaves by that one."
        );
    }
    for (name, _) in &places {
        let _ = writeln!(
            out,
            "\t\tiifname \"{name}\" ct state {{ new, untracked }} fib daddr . iif type local \
             update @{OWN}.{name} {{ ip daddr }}"
        );
    }
    for network in config
        .networks
        .iter()
        .filter(|network| network.marked_exposed().is_some())
    {
        let name = &network.name.value;
        let _ = writeln!(
            out,
            "\n\t\t# On {name}, which the internet reaches into: a new conversation from\n\
             \t\t# an address no internet sender has, to one of this machine's that\n\
             \t\t# the internet routes to, is a forgery. Where this machine's own\n\
             \t\t# address there is one the internet does not route, what is in front\n\
             \t\t# of it is a private realm -- a provider's own network, a laboratory\n\
             \t\t# -- whose addresses are its neighbours'.\n\
             \t\tiifname \"{name}\" ct state {{ new, untracked }} ip saddr @{BOGONS} ip daddr != \
             @{BOGONS} counter drop"
        );
    }
    let exempt = exempted(config);
    for feed in atomos_config::threats::blocking(config) {
        let (set, word) = (atomos_feeds::sets::blocked(feed), feed.word());
        let _ = writeln!(
            out,
            "\n\t\t# A new conversation from an address {} lists (decision 0092){}.\n\
             \t\tct state {{ new, untracked }} {exempt}ip saddr @{set} counter name \
             \"repelled.{word}\" drop",
            feed.provider(),
            if exempt.is_empty() {
                ""
            } else {
                ", but\n\t\t# the administrators' way in, which no set filled at run time may \
                 cut\n\t\t# (A-8 (a), roadmap M21.24)"
            }
        );
    }
    let proxied = filtering::proxied(config);
    if !proxied.is_empty() {
        let _ = writeln!(
            out,
            "\n\t\t# The SYN proxy: a handshake answered with a cookie, and the sender's\n\
             \t\t# answer to it checked, before the service or the tracker hears of\n\
             \t\t# it; the checked handshake reaches the service over the loopback.\n\
             \t\t# Its segment size is one the narrowest common path holds, as it\n\
             \t\t# answers before it knows the path."
        );
    }
    for opening in proxied {
        let _ = writeln!(
            out,
            "\t\tiifname \"{}\" meta nfproto ipv4 tcp dport {} fib daddr . iif type local ct \
             state {{ invalid, untracked }} synproxy mss {} wscale {WINDOW_SCALE} timestamp \
             sack-perm\t# {}",
            opening.network,
            opening.port,
            filtering::PROXIED_MSS,
            opening.because
        );
    }
    out
}

/// One of the administrators' ways in (the owner's A-8 (a), roadmap
/// M21.24): SSH on each interface of a network it is reachable from, and
/// the `WireGuard` access into such a network on the network the internet
/// reaches into -- what the proof before the version holds no set filled at
/// run time able to cut ([`proof`]).
struct WayIn<'c> {
    /// The interface it arrives on.
    device: String,
    /// The network that interface is on.
    network: &'c Network,
    /// Its protocol.
    protocol: Protocol,
    /// Its port.
    port: u16,
    /// What it is, as the proof's refusal says it.
    because: String,
}

/// The administrators' ways in, each interface's ([`WayIn`]), in the order
/// of the openings.
fn administrators(config: &Config) -> Vec<WayIn<'_>> {
    let reached: Vec<&str> = config
        .ssh
        .iter()
        .flat_map(|ssh| ssh.reachable_from.value.iter())
        .map(|network| network.value.as_str())
        .collect();
    let mut ways = Vec::new();
    for opening in atomos_config::openings::openings(config) {
        let administered = match opening.of() {
            Of::Ssh => true,
            Of::WireGuard(network) => reached.contains(&network.as_str()),
            _ => false,
        };
        if !administered {
            continue;
        }
        for network in config
            .networks
            .iter()
            .filter(|network| network.name.value == opening.network())
        {
            for device in devices(config, opening.network()) {
                ways.push(WayIn {
                    because: match opening.of() {
                        Of::Ssh => format!("ssh on {}", device.name),
                        _ => format!("{} on {}", opening.because(), device.name),
                    },
                    device: device.name,
                    network,
                    protocol: opening.protocol(),
                    port: opening.port(),
                });
            }
        }
    }
    ways
}

/// The match that keeps the administrators' ways in out of a threat feed's
/// drop, `iifname . meta l4proto . th dport != { ... } `, with the space
/// after it; nothing where there is none.
fn exempted(config: &Config) -> String {
    let ways: Vec<String> = administrators(config)
        .into_iter()
        .map(|way| {
            format!(
                "\"{}\" . {} . {}",
                way.device,
                way.protocol.word(),
                way.port
            )
        })
        .collect();
    if ways.is_empty() {
        return String::new();
    }
    format!(
        "iifname . meta l4proto . th dport != {{ {} }} ",
        ways.join(", ")
    )
}

/// What the set of bogons is named in the ruleset.
const BOGONS: &str = "bogons";

/// What the early chain drops of what the internet sends a service
/// narrowed to countries (decision 0092): a packet to one of its ports on
/// a network the internet reaches into, for an address of this machine's
/// there, from outside the countries -- before the tracker or the SYN
/// proxy hears of it, and counted by the service's name.
fn narrowed(config: &Config) -> String {
    let mut out = String::new();
    for opening in openings(config) {
        let Some((set, service)) = &opening.countries else {
            continue;
        };
        if out.is_empty() {
            let _ = writeln!(
                out,
                "\n\t\t# What the internet sends a service narrowed to countries, from\n\
                 \t\t# outside them, by DB-IP's database (decision 0092): the set holds\n\
                 \t\t# the database the image carries until a version fetched is loaded.\n\
                 \t\t# Over IPv6, which no country is known of, nothing: IPv6 is off on\n\
                 \t\t# every machine, and a narrowing holds without that."
            );
        }
        let _ = writeln!(
            out,
            "\t\tiifname \"{from}\" meta nfproto ipv4 {protocol} dport {port} fib daddr . iif type \
             local ip saddr != @{set} counter name \"narrowed.{service}\" drop\n\
             \t\tiifname \"{from}\" meta nfproto ipv6 {protocol} dport {port} counter name \
             \"narrowed.{service}\" drop",
            from = opening.from,
            protocol = opening.protocol.word(),
            port = opening.port
        );
    }
    out
}

/// What the table declares for the threat feeds and the countries
/// (`reputation` in the baseline, decision 0092): a set of each feed the
/// firewall drops by, empty until the loader fills it, and its three
/// counters -- what a client sent to it, what it sent through this machine,
/// and what it sent to this machine itself, each chain's apart; and a set
/// of each set of countries a service is narrowed to, declared empty and
/// filled from the image's floor in the same transaction ([`floor`]), and a
/// counter of each service narrowed. None on a machine that does neither.
fn reputation(config: &Config) -> String {
    let mut out = String::new();
    for feed in atomos_config::threats::blocking(config) {
        let word = feed.word();
        let _ = writeln!(
            out,
            "\t# What {} lists, filled by atomos-feeds-sets from\n\
             \t# the version kept (decision 0092) --\n\
             \t# {}.\n\
             \tset {} {{\n\t\ttype ipv4_addr\n\t\tflags interval\n\t}}\n\
             \tcounter dropped.{word} {{\n\t}}\n\
             \tcounter refused.{word} {{\n\t}}\n\
             \tcounter repelled.{word} {{\n\t}}\n",
            feed.provider(),
            feed.lists(),
            atomos_feeds::sets::blocked(feed)
        );
    }
    let mut services = Vec::new();
    for countries in atomos_config::threats::narrowings(config) {
        let _ = writeln!(
            out,
            "\t# The networks DB-IP locates in {}: the image's floor, filled\n\
             \t# below in this transaction, until atomos-feeds-sets loads a\n\
             \t# version believed (decision 0092).\n\
             \tset {} {{\n\t\ttype ipv4_addr\n\t\tflags interval\n\t}}\n",
            countries.join(", "),
            atomos_config::threats::country_set(&countries)
        );
    }
    for service in &config.services {
        if atomos_config::threats::countries_of(service).is_empty()
            || atomos_config::threats::exposed(config, service).is_empty()
        {
            continue;
        }
        services.push(service.name.value.clone());
    }
    for service in services {
        let _ = writeln!(out, "\tcounter narrowed.{service} {{\n\t}}\n");
    }
    out
}

/// What fills the sets of countries after the table (`floor` in the
/// baseline, decision 0092): the image's floor of DB-IP's database, the
/// transaction the threats module writes from it
/// ([`atomos_feeds::floor::SETS`]), included -- so that each load of the
/// ruleset, at a start or a reload, narrows by the floor in the transaction
/// that declares the sets, and no narrowed service is reached from the
/// whole internet before the loader runs. None where nothing is narrowed.
fn floor(config: &Config) -> String {
    if atomos_config::threats::narrowings(config).is_empty() {
        return String::new();
    }
    format!(
        "\n# The sets of countries, filled from the image's floor of DB-IP's\n\
         # database in this transaction (decision 0092).\n\
         include \"{}\"\n",
        atomos_feeds::floor::SETS
    )
}

/// What the forward chain drops by the threat feeds (`blocked` in the
/// baseline, decision 0092): a new connection a client of a network this
/// machine forwards for makes to an address a feed lists -- logged at most
/// ten a second with the client's address, which the journal keeps, and
/// counted -- and one from such an address. None where the machine drops
/// by no feed.
fn blocked(config: &Config) -> String {
    let feeds = atomos_config::threats::blocking(config);
    let mut out = String::new();
    if feeds.is_empty() {
        return out;
    }
    let _ = writeln!(
        out,
        "\n\t\t# A new connection to or from an address a threat feed lists: a\n\
         \t\t# botnet's controller, a hijacked netblock (decision 0092). What a\n\
         \t\t# client sends is logged with its address, ten a second at most."
    );
    for feed in feeds {
        let (set, word) = (atomos_feeds::sets::blocked(feed), feed.word());
        let _ = writeln!(
            out,
            "\t\tip daddr @{set} limit rate 10/second burst 20 packets log prefix \
             \"atomos-blocked {word}: \" level warn\n\
             \t\tip daddr @{set} counter name \"dropped.{word}\" drop\n\
             \t\tip saddr @{set} counter name \"refused.{word}\" drop"
        );
    }
    out
}

/// What the early chains and the input chain refer to, declared on the table
/// (`objects` in the baseline): the set of bogons, where a network the
/// internet reaches into is ([`filtering::BOGONS`], intervals); this
/// machine's own addresses on each of several ways out ([`OWN`]); the
/// timeout of what it translates ([`TRANSLATED`]); and the SYN proxy's
/// thresholds, included from [`filtering::HANDSHAKE_LIMITS`].
fn objects(config: &Config) -> String {
    let mut out = String::new();
    if config
        .networks
        .iter()
        .any(|network| network.marked_exposed().is_some())
    {
        let _ = writeln!(
            out,
            "\t# What no sender on the internet has: the IANA special-purpose\n\
             \t# registry's blocks that are not globally reachable (RFC 6890), and\n\
             \t# multicast, which is never a source. Constant: nothing changes it\n\
             \t# while the ruleset holds it, so the proof before the version\n\
             \t# reads it as written (decision 0309).\n\
             \tset {BOGONS} {{\n\t\ttype ipv4_addr\n\t\tflags constant, interval\n\t\telements = {{ {} }}\n\t}}\n",
            filtering::bogons().join(", ")
        );
    }
    for (name, _) in places(config) {
        let _ = writeln!(
            out,
            "\t# This machine's addresses on {name}, one of its ways out, as what\n\
             \t# arrives asks for them: one handed out may change.\n\
             \tset {OWN}.{name} {{\n\t\ttype ipv4_addr\n\t\tsize 16\n{}\t}}\n",
            OWN_KEPT.lines()
        );
    }
    if config.cluster.is_some() {
        let _ = writeln!(
            out,
            "\t# The addresses this member's own pods send from: its subnet of the\n\
             \t# pods' range, as k3s's flannel says it at every start. k3s's unit\n\
             \t# writes it to {} and loads it, and every\n\
             \t# load of the ruleset includes it.\n\
             \tset {PODS_OWN} {{\n\t\ttype ipv4_addr\n\t\tflags interval\n\t}}\n",
            atomos_node::pods::FILE
        );
    }
    if !filtering::translated(config).is_empty() {
        let _ = writeln!(
            out,
            "\t# A connection this machine translates, remembered idle for two hours\n\
             \t# and four minutes: the least RFC 5382 allows a translator, and longer\n\
             \t# than TCP's keepalive. Every other keeps the kernel's five days.\n\
             \tct timeout {TRANSLATED} {{\n\t\tprotocol tcp\n\t\tl3proto ip\n\
             \t\tpolicy = {{ established: {} }}\n\t}}\n",
            filtering::ESTABLISHED_SECONDS
        );
    }
    if !filtering::proxied(config).is_empty() {
        let _ = writeln!(
            out,
            "\t# The SYN proxy's thresholds, a limit for each port, of the table\n\
             \t# atomos-connection-table sizes at every start.\n\
             \tinclude \"{}\"\n",
            filtering::HANDSHAKE_LIMITS
        );
    }
    out
}

/// The SYN proxy's thresholds, as the image carries them in
/// [`filtering::HANDSHAKE_LIMITS`] (`handshakes` in the step): for the least
/// table, which [`TABLE_UNIT`] writes again for the table it sizes -- empty
/// where no port is proxied.
fn handshakes(config: &Config) -> String {
    let limits: Vec<String> = filtering::proxied(config)
        .into_iter()
        .map(|opening| opening.limit)
        .collect();
    filtering::handshake_limits(u64::from(CONNECTION_TABLE), &limits)
}

/// Everything the configuration asks to be reachable, and nothing else --
/// [`atomos_config::openings`], each with how much of it one client may have,
/// so that the rule in the image says why it exists and the one above it how
/// much.
fn openings(config: &Config) -> Vec<Opening> {
    atomos_config::openings::openings(config)
        .into_iter()
        .map(|opening| {
            let flood = flood(&opening);
            let proxied = filtering::is_proxied(config, &opening);
            let peer = match opening.of() {
                atomos_config::openings::Of::Backup(address)
                | atomos_config::openings::Of::Failover(address)
                | atomos_config::openings::Of::Cluster(address) => Some(address.clone()),
                _ => None,
            };
            let countries = match opening.of() {
                Of::Service(_) => atomos_config::threats::narrowed_on(
                    config,
                    opening.network(),
                    opening.protocol(),
                    opening.port(),
                )
                .map(|service| {
                    (
                        atomos_config::threats::country_set(&atomos_config::threats::countries_of(
                            service,
                        )),
                        service.name.value.clone(),
                    )
                }),
                _ => None,
            };
            Opening {
                countries,
                proxied,
                from: opening.network().to_owned(),
                protocol: opening.protocol(),
                port: opening.port(),
                because: opening.because().to_owned(),
                flood,
                peer,
            }
        })
        .collect()
}

/// How `opening`'s limit is kept: its set, named like every set the
/// ruleset declares (see `route_limit`), and how it counts an IPv6 sender.
fn flood(opening: &atomos_config::openings::Opening) -> Flood {
    let from = opening.network();
    let set = match opening.of() {
        Of::Resolver => format!("served.dns.{from}"),
        Of::ResolverOverTcp => format!("served.dns_tcp.{from}"),
        Of::Dhcp => format!("served.dhcp.{from}"),
        Of::Clock => format!("served.ntp.{from}"),
        Of::ClockKeys => format!("served.nts.{from}"),
        Of::Ssh => format!("ssh.{from}"),
        Of::Receiver => format!("receive.{from}"),
        Of::Backup(_) => format!("backup.{from}"),
        Of::Failover(_) => format!("failover.{from}"),
        Of::WireGuard(network) => format!("wireguard.{network}"),
        Of::Link(link) => format!("link.{link}"),
        // A set for each port and member's address: the ports opened to
        // each other member of the cluster (decision 0148).
        Of::Cluster(_) => format!(
            "cluster.{}{}.{from}",
            opening.protocol().word(),
            opening.port()
        ),
        // A set for each port, as a service's: multicast DNS, SSDP and the
        // answers to the reflector's searches are three rules.
        Of::Reflector => format!(
            "reflect.{}{}.{from}",
            opening.protocol().word(),
            opening.port()
        ),
        // A set for each port: two ports of one service are two rules, and a
        // set is declared once.
        Of::Service(service) => format!(
            "service.{service}.{}{}.{from}",
            opening.protocol().word(),
            opening.port()
        ),
    };
    Flood {
        set,
        limit: *opening.limit(),
        by_prefix: *opening.of() == Of::Receiver,
    }
}

/// The set an echo's ceiling counts in, on `network`: named like every set
/// the ruleset declares.
fn echo_set(network: &str) -> String {
    format!("echo.{network}")
}

/// A count and what it counts, as a person says it: `1 opening`, `6 openings`.
fn counted(count: usize, what: &str) -> String {
    if count == 1 {
        format!("1 {what}")
    } else {
        format!("{count} {what}s")
    }
}

/// The openings as they appear in the ruleset -- and, over each link between
/// sites, the one thing its other end may ask this machine itself: whether
/// the link carries, an echo from its address there to this end's (Q-274).
fn written(config: &Config, openings: &[Opening]) -> String {
    let mut out = String::new();
    for link in &config.links {
        let own = link.address.split('/').next().unwrap_or(&link.address);
        let _ = writeln!(
            out,
            "\n\t\t# The link {} to {}: whether it carries, asked by its other end.\n\
             \t\tiifname \"{}\" ip saddr {} ip daddr {own} icmp type echo-request accept",
            link.name, link.peer.name, link.name, link.peer.address
        );
    }
    for network in atomos_config::openings::echoed(config) {
        let _ = writeln!(out, "\n\t\t# An echo, from what {network} is.");
        for device in devices(config, network) {
            // From a sender the echo's set holds, as an opening is.
            let _ = writeln!(
                out,
                "\t\tiifname \"{}\" icmp type echo-request update @{}{SEEN} {{ ip saddr }} accept",
                device.name,
                echo_set(network)
            );
        }
    }
    let mut network = "";

    for opening in openings {
        if opening.from != network {
            network = &opening.from;
            let _ = writeln!(
                out,
                "\n\t\t# What may be reached from {network}, and nothing else."
            );
        }
        let within = atomos_config::openings::within(config, &opening.from);
        // Accepted by recording the sender in a plain set beside the
        // ceiling's (`seen_set`): a ceiling's set that is full takes no new
        // sender, and its rule then matches nothing -- an accept of its own
        // would let every new sender past uncounted. A full plain set fails
        // the update, and the accept with it, so a full set refuses the
        // senders it has no room for until the ones it holds have been quiet
        // for `IDLE`. Not a lookup in the ceiling's set: one whose elements
        // carry a limit matches nothing at all (the behaviour oracle,
        // `a_client_of_a_served_network_is_answered_through_the_ruleset`).
        // The update stands after the port, where a claim's needle ends
        // (`firewall:within`).
        //
        // Not on the network the internet reaches into: there a sender is
        // added on its first packet, before any handshake, and one who
        // forges source addresses fills a set in under a second -- a full
        // set that refused would take every public service away for as
        // long as the forging went on. There a full set stops counting and
        // the service goes on; on any other network a forger is local, and
        // the set refuses.
        let exposed = is_exposed(config, &opening.from);
        let set = &opening.flood.set;
        let (ipv4, ipv6) = match opening.flood.limit.by {
            Source::Address => (
                format!("update @{set}{SEEN} {{ ip saddr }}"),
                Some(format!(
                    "update @{set}{SIXTY_FOUR}{SEEN} {{ {} }}",
                    ipv6_sender(config, opening).0
                )),
            ),
            Source::Hardware => (format!("update @{set}{SEEN} {{ ether saddr }}"), None),
        };
        for device in reached_over(config, opening) {
            let (protocol, port) = (opening.protocol.word(), opening.port);
            if exposed {
                // Below the SYN proxy's threshold, and so what a client of a
                // port under no flood is accepted by; above it, the proxy
                // hands the handshake on over the loopback. The backup's
                // endpoint, which the proxy never answers, from its one
                // address alone, as on any network.
                let from = opening
                    .peer
                    .as_ref()
                    .map_or_else(String::new, |peer| format!(" ip saddr {peer}"));
                let _ = writeln!(
                    out,
                    "\t\tiifname \"{device}\"{from} {protocol} dport {port} accept\t# {}",
                    opening.because
                );
                continue;
            }
            let (from_ipv4, from_ipv6) = match (&opening.peer, &within) {
                (Some(peer), _) => (format!(" ip saddr {peer}"), String::new()),
                (None, Some(subnet)) => (
                    format!(" ip saddr {subnet}"),
                    format!(" ip6 saddr {}", atomos_config::openings::LINK_LOCAL),
                ),
                (None, None) => (String::new(), String::new()),
            };
            let _ = writeln!(
                out,
                "\t\tiifname \"{device}\"{from_ipv4} {protocol} dport {port} {ipv4} accept\t# {}{}",
                opening.because,
                if within.is_some() && opening.peer.is_none() {
                    ", from the network's own subnet"
                } else {
                    ""
                }
            );
            // One peer is one IPv4 address: nothing of IPv6 is accepted.
            if let Some(ipv6) = ipv6.as_ref().filter(|_| opening.peer.is_none()) {
                let _ = writeln!(
                    out,
                    "\t\tiifname \"{device}\"{from_ipv6} {protocol} dport {port} {ipv6} accept\t# the \
                     same, over IPv6{}",
                    if within.is_some() {
                        ", from its link's neighbours"
                    } else {
                        ""
                    }
                );
            }
        }
    }
    out
}

/// One interface a network is on this machine.
#[derive(Debug, Clone)]
struct Device {
    name: String,
    /// Whether what arrives on it carries a hardware address: the wire's
    /// does, a tunnel's does not -- so what is counted by hardware is
    /// counted on the wire alone.
    wired: bool,
}

/// What a packet for this machine has to be for: an address it has on the
/// interface the packet came in on.
///
/// Beside a wire, a `WireGuard` tunnel and the wire are one network, with
/// the machine's one address on both -- and the kernel keeps an address local
/// to one interface alone, so that asked by the interface, one of the two
/// would drop what is for the network's own address. There, the two are
/// asked together: a packet for any address of this machine's but the
/// network's is dropped. Broadcast stays on both, as everywhere.
fn arrival(config: &Config) -> String {
    let joined: Vec<(&str, String, String, String)> = config
        .networks
        .iter()
        .filter_map(|network| {
            let tunnel = config.beside(network)?;
            let address = network.address.value.fixed()?.host().to_string();
            let why = format!(
                "{} and the WireGuard tunnel beside its wire are one network.",
                network.name.value
            );
            Some((network.name.value.as_str(), tunnel, address, why))
        })
        // A link's tunnel has its end's address on the first network it
        // provides (Q-274): the two are asked together as well.
        .chain(config.links.iter().filter_map(|link| {
            let wire = link.sends.first()?;
            let address = link.address.split('/').next()?.to_owned();
            let why = format!(
                "{wire} and the link {} have this machine's address on {wire} alike.",
                link.name
            );
            Some((wire.as_str(), link.name.clone(), address, why))
        }))
        .collect();
    let every = "fib daddr . iif type != { local, broadcast, multicast } drop";
    let pods = pods_to_their_api_server(config);
    if joined.is_empty() {
        return format!("{pods}\t\t{every}\n");
    }
    let mut named: Vec<String> = Vec::new();
    for (wire, tunnel, ..) in &joined {
        for name in [format!("\"{wire}\""), format!("\"{tunnel}\"")] {
            once(&mut named, name);
        }
    }
    let mut out = format!("{pods}\t\tiifname != {{ {} }} {every}\n", named.join(", "));
    for (wire, tunnel, address, why) in joined {
        let _ = writeln!(
            out,
            "\t\t# {why}\n\
             \t\tiifname {{ \"{wire}\", \"{tunnel}\" }} fib daddr type local ip daddr != {address} drop"
        );
    }
    out
}

/// The bridge k3s's pods are on, a member of a cluster's: flannel's.
const PODS_BRIDGE: &str = "cni0";

/// The tunnel the pods' packets cross between members by: flannel's
/// `wireguard-native` backend's interface, of the name flannel gives it.
const PODS_TUNNEL: &str = "flannel-wg";

/// The interfaces a pod's packet to another pod crosses a member by, each
/// as the ruleset names it, and the pairs a pod's packet goes in and out
/// by: in on its bridge, its own interface -- a frame bridged from it -- or
/// the tunnel, and out by any of them alike (decision 0148).
fn pods_crossings() -> Vec<(Vec<String>, Vec<String>)> {
    let exact = vec![PODS_BRIDGE.to_owned(), PODS_TUNNEL.to_owned()];
    let own = vec![format!("{PODS_PREFIX}*")];
    let mut out = Vec::new();
    for from in [&exact, &own] {
        for to in [&exact, &own] {
            out.push((from.clone(), to.clone()));
        }
    }
    out
}

/// What the names of the interfaces k3s's pods are on begin with, one each,
/// which nftables matches with a `*` after it: every interface so named is
/// a pod's, as the configuration names none so.
const PODS_PREFIX: &str = atomos_config::project::POD_INTERFACE_PREFIX;

/// The pods' addresses, as the ruleset says them.
const POD_RANGE: &str = atomos_config::project::POD_RANGE;

/// The set of the addresses this member's own pods send from, which k3s's
/// unit fills ([`atomos_node::pods`]).
const PODS_OWN: &str = atomos_node::pods::SET;

/// What every load of a member's ruleset includes after its table: the
/// set's element as k3s's unit last wrote it -- nothing before k3s's first
/// start, when no pod exists to send. None for any other machine.
fn pods(config: &Config) -> String {
    if config.cluster.is_none() {
        return String::new();
    }
    format!(
        "\n# The addresses this member's own pods send from, as k3s's unit last\n\
         # wrote them (decision 0148); none before its first start.\n\
         include \"{}/*.nft\"\n",
        atomos_node::pods::DIRECTORY
    )
}

/// What a member of a cluster's pods ask of its own API server (decision
/// 0148): the cluster's service address, translated to this machine's on
/// the cluster's network as the pod's packet arrives on their bridge --
/// where the address is no local one of the bridge's, and the check after
/// it would drop the packet. Nothing for any other machine.
fn pods_to_their_api_server(config: &Config) -> String {
    let Some(cluster) = &config.cluster else {
        return String::new();
    };
    format!(
        "\t\t# The cluster {}'s pods, to this member's API server.\n\
         \t\tiifname \"{PODS_BRIDGE}\" ip saddr {POD_RANGE} ip daddr {} tcp dport {} accept\n",
        cluster.name,
        cluster.address,
        atomos_config::project::API_PORT
    )
}

/// The interfaces a network is on this machine: its own, and the tunnel
/// beside it where a `WireGuard` access joins it -- whose peers are the
/// network's clients, and so reach what the wire's clients reach (Q-017,
/// Q-132).
fn devices(config: &Config, network: &str) -> Vec<Device> {
    let beside = config
        .networks
        .iter()
        .filter(|declared| declared.name.value == network)
        .find_map(|declared| config.beside(declared));
    std::iter::once(Device {
        name: network.to_owned(),
        wired: true,
    })
    .chain(beside.map(|name| Device { name, wired: false }))
    .collect()
}

/// Every pair of interfaces what crosses from one network to another
/// crosses between.
fn pairs(config: &Config, from: &str, to: &str) -> Vec<(Device, Device)> {
    let to = devices(config, to);
    devices(config, from)
        .into_iter()
        .flat_map(|from| to.iter().map(move |to| (from.clone(), to.clone())))
        .collect()
}

/// The interfaces an opening is reached over: its network's -- but the
/// wire's alone for what is counted by hardware, which is DHCP, asked before
/// a client has an address: a peer has its address from its file, and no
/// hardware address for the tunnel to count by.
fn reached_over(config: &Config, opening: &Opening) -> Vec<String> {
    devices(config, &opening.from)
        .into_iter()
        .filter(|device| device.wired || opening.flood.limit.by == Source::Address)
        .map(|device| device.name)
        .collect()
}

/// The sets the openings' ceilings count in, declared once for the whole
/// table.
fn sets(config: &Config, openings: &[Opening]) -> String {
    let mut out = String::new();

    // And one per opening, which is where a rate limit keeps its count. These
    // are written rather than declared by anybody: §12 says every service is
    // rate limited and that nobody has to switch it on.
    // A set two openings count in -- one port opened to each other member of
    // a cluster -- is declared once.
    let mut declared = std::collections::BTreeSet::new();
    for opening in openings {
        if !declared.insert(opening.flood.set.as_str()) {
            continue;
        }
        out.push_str(&sender_sets(config, opening));
    }
    for network in atomos_config::openings::echoed(config) {
        let _ = writeln!(
            out,
            "\t# On {network}: {}, counted per packet at {}.\n\
             \tset {} {{\n\t\ttype ipv4_addr\n\t\tsize 65535\n{}\t}}\n",
            ECHO.counts,
            ECHO.nft(),
            echo_set(network),
            IDLE.lines()
        );
        let _ = writeln!(out, "{}", seen_set(&echo_set(network), "ipv4_addr"));
    }
    out
}

/// How an IPv6 sender to `opening` is counted, and what that is called.
///
/// From the internet, by the /64 it is in: the least network an IPv6 sender
/// has (RFC 6177), and counted by its address alone one sender would be as
/// many clients as the addresses it takes. On any other network, by its
/// address: there every client of the network shares one /64, and a count
/// by it would let one client use up every other's allowance -- but for an
/// opening counted by the prefix everywhere ([`Flood::by_prefix`]), where
/// a client of the network holding many addresses is the greater harm: the
/// receiver's, whose administrator has IPv4 beside it.
fn ipv6_sender(config: &Config, opening: &Opening) -> (String, &'static str) {
    if is_exposed(config, &opening.from) {
        (
            format!("ip6 saddr and {PREFIX_64}"),
            "/64, the least a sender has",
        )
    } else if opening.flood.by_prefix {
        (
            format!("ip6 saddr and {PREFIX_64}"),
            "/64, as one host may take any number of addresses of it",
        )
    } else {
        (
            "ip6 saddr".to_owned(),
            "address, the network's clients sharing one /64",
        )
    }
}

/// Whether `network` is one the internet reaches into -- one of several,
/// where the machine goes out by several (Q-272).
fn is_exposed(config: &Config, network: &str) -> bool {
    config.is_exposed(network)
}

/// What an IPv6 per-sender set's name ends in: the set beside its IPv4 one.
const SIXTY_FOUR: &str = ".6";

/// The mask of a /64, the least network an IPv6 sender has (RFC 6177): what
/// a sender is counted by over IPv6.
const PREFIX_64: &str = "ffff:ffff:ffff:ffff::";

/// The sets one opening's ceilings keep their counts in.
fn sender_sets(config: &Config, opening: &Opening) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "\t# On {}: {}, counted per {} at {}.",
        opening.from,
        opening.flood.limit.counts,
        match opening.flood.limit.counting {
            Counting::EveryPacket => "packet",
            Counting::NewConnection => "new connection",
            Counting::HandshakeBegun => "handshake begun",
        },
        opening.flood.limit.nft()
    );
    let _ = writeln!(out, "\tset {} {{", opening.flood.set);
    let _ = writeln!(
        out,
        "\t\ttype {}",
        match opening.flood.limit.by {
            Source::Address => "ipv4_addr",
            Source::Hardware => "ether_addr",
        }
    );
    // As many clients as a network can hold, and no memory until one of
    // them turns up: a smaller ceiling would be a set that fills up under
    // exactly the attack it is there for, and a full set matches nothing.
    let _ = writeln!(out, "\t\tsize 65535");
    // Longer than the longest window a limit uses, because the entry *is*
    // the count: one that expired mid-window would hand the client a fresh
    // allowance.
    out.push_str(&IDLE.lines());
    let _ = writeln!(out, "\t}}\n");
    // The same over IPv6, in a set of its own: see `ipv6_sender`.
    if opening.flood.limit.by == Source::Address {
        let _ = writeln!(
            out,
            "\t# The same over IPv6, counted per {}.\n\
             \tset {}{SIXTY_FOUR} {{\n\t\ttype ipv6_addr\n\t\tsize 65535\n{}\t}}\n",
            ipv6_sender(config, opening).1,
            opening.flood.set,
            IDLE.lines()
        );
    }
    // Where a full set refuses, the senders accepted: a plain set beside
    // each one the ceiling counts in -- a lookup in a set whose elements
    // carry a limit matches nothing, and an update into a full plain set
    // fails, so the accept that makes it refuses.
    if !is_exposed(config, &opening.from) {
        let (ipv4, ipv6) = match opening.flood.limit.by {
            Source::Address => ("ipv4_addr", true),
            Source::Hardware => ("ether_addr", false),
        };
        let _ = writeln!(out, "{}", seen_set(&opening.flood.set, ipv4));
        if ipv6 {
            let _ = writeln!(
                out,
                "{}",
                seen_set(&format!("{}{SIXTY_FOUR}", opening.flood.set), "ipv6_addr")
            );
        }
    }
    out
}

/// What a set of the senders accepted is named after its ceiling's set.
const SEEN: &str = ".seen";

/// The plain set of the senders accepted beside the ceiling's set `of`.
fn seen_set(of: &str, kind: &str) -> String {
    format!(
        "\t# The senders accepted beside {of}: full, it refuses.\n\
         \tset {of}{SEEN} {{\n\t\ttype {kind}\n\t\tsize 65535\n{}\t}}\n",
        IDLE.lines()
    )
}

/// How long a client is remembered after it stops asking.
const IDLE: Expiry = Expiry(10 * 60);

/// How long the count of a client's new connections of a second is kept.
const NEW_KEPT: Expiry = Expiry(60);

/// The rules that count what arrives, above the state check.
///
/// Each a client's own, and an opening's: the test's prober relies on it,
/// asking a network's ports beside the other networks' and beside a scan
/// from the same network (`Asker`, in atomos-testd). A limit here not keyed
/// on the sender, or one on all of a sender's new connections, would let
/// those asks drop one another, and a closed port's claim hold for the wrong
/// reason: a change of that kind is one to the prober as well.
///
/// **Above**, for the reason the forward chain's limits are: below it almost
/// every packet has already been accepted as part of an established
/// conversation — and for a service without connections, conntrack calls the
/// second query of a client that reused its source port "established". A limit
/// there would count the first packet of each conversation and call itself a
/// limit on requests.
fn guards(config: &Config, openings: &[Opening]) -> String {
    let mut out = String::new();
    let echoed = atomos_config::openings::echoed(config);
    if openings.is_empty() && echoed.is_empty() {
        return out;
    }

    let _ = writeln!(
        out,
        "\n\t\t# How much one client may have of each of these, before what may be\n\
         \t\t# reached at all is decided below. A ceiling one machine can exhaust\n\
         \t\t# would take the service away from everybody else, so each is counted\n\
         \t\t# per client (§12)."
    );
    // By `update`, which keeps a sender's entry while it asks, as the set of
    // the senders accepted beside it does (`seen_set`): an entry made by
    // `add` lapses ten minutes after its first packet however busy the
    // sender, and an accepted sender could outlive its count -- uncounted,
    // where the ceiling's set had meanwhile filled.
    // And counted once: a port opened to several peers in one set is one
    // ceiling, which a rule for each peer would spend as many times.
    let mut counted = std::collections::BTreeSet::new();
    for opening in openings {
        if !counted.insert((
            opening.flood.set.as_str(),
            opening.protocol.word(),
            opening.port,
        )) {
            continue;
        }
        let (new, key) = (
            opening.flood.limit.counting.nft(),
            opening.flood.limit.by.nft(),
        );
        for device in reached_over(config, opening) {
            if opening.proxied && device == opening.from {
                out.push_str(&proven(opening));
            }
            let _ = writeln!(
                out,
                "\t\tiifname \"{device}\" {} dport {}{new} update @{} {{ {key} limit rate over {} }} drop\t# {}",
                opening.protocol.word(),
                opening.port,
                opening.flood.set,
                opening.flood.limit.nft(),
                opening.flood.limit.counts
            );
            if opening.flood.limit.by == Source::Address {
                let (key, per) = ipv6_sender(config, opening);
                let _ = writeln!(
                    out,
                    "\t\tiifname \"{device}\" {} dport {}{new} update @{}{SIXTY_FOUR} {{ {key} limit \
                     rate over {} }} drop\t# the same over IPv6, per {per}",
                    opening.protocol.word(),
                    opening.port,
                    opening.flood.set,
                    opening.flood.limit.nft(),
                );
            }
        }
    }
    // Every echo, not the first of each: what ping sends next is the same
    // conversation to conntrack.
    for network in echoed {
        for device in devices(config, network) {
            let _ = writeln!(
                out,
                "\t\tiifname \"{}\" icmp type echo-request update @{} {{ ip saddr limit rate over \
                 {} }} drop\t# {}",
                device.name,
                echo_set(network),
                ECHO.nft(),
                ECHO.counts
            );
        }
    }
    out
}

/// The guards of an opening the SYN proxy answers, beside those on its
/// network, which count what comes below the proxy's threshold: counted
/// where the handshake its sender completed reaches the service, over the
/// loopback, and so only for senders that answered the proxy's cookie -- a
/// flood of forged ones never fills the set, nor uses up a real client's
/// allowance. The machine's own connections to itself are not counted.
fn proven(opening: &Opening) -> String {
    format!(
        "\t\tiif lo tcp dport {port} ct state new fib saddr type != local update @{set} {{ ip saddr \
         limit rate over {rate} }} drop\t# {because}, once the SYN proxy has checked the \
         handshake\n",
        port = opening.port,
        set = opening.flood.set,
        rate = opening.flood.limit.nft(),
        because = opening.flood.limit.counts,
    )
}

/// How much may cross, which is decided before whether anything may.
///
/// The limits sit **above** the state check on purpose. Below it, almost every
/// packet would already have been accepted as part of an established
/// conversation and a limit would only ever count the first packet of each —
/// which is a limit on new conversations wearing the name of a limit on
/// traffic. Above it, every forwarded packet is counted.
///
/// **Each way on its own** (Q-124): `egress` counts what the source network
/// sends, by the rules' own match, and `ingress` what comes back to it — the
/// replies of the conversations it began, told by conntrack's record of how
/// each began. Without the second, a rate on the way out held the upload and
/// let the download run at the line's speed.
///
/// A route's rate is a named limit of its own each way, and a limit can only
/// ever drop (§11b).
///
/// A rate counts **packets**, which is what nftables counts and what
/// `<count>/<window>` says without a unit
/// ([Q-036](../../../docs/QUESTIONS.md)).
fn limits(config: &Config) -> String {
    let mut out: Vec<String> = Vec::new();

    // What a network's clients start, every route from it taken together:
    // one bucket each way for the network, whichever route the traffic
    // takes (roadmap M5.64). What the routes carry and nothing else -- a
    // port none of them names is dropped all the same, and is not the
    // network's to count.
    for network in &config.networks {
        let Some(rated) = network.rated() else {
            continue;
        };
        let name = &network.name.value;
        let what = format!("what {name} starts, together");
        for route in config
            .firewall
            .routes
            .iter()
            .filter(|route| &route.from.value == name)
        {
            let carriage = Carriage::of(route);
            for (from, to) in pairs(config, name, &route.to.value) {
                for way in Way::BOTH {
                    if rated.way(way).is_none() {
                        continue;
                    }
                    out.extend(through(
                        way,
                        (&from.name, &to.name),
                        &carriage,
                        (&network_limit(name, way), &what),
                    ));
                }
            }
        }
    }

    // What the entry permits, counted together: each of its rules -- a TCP
    // and a UDP one, an echo -- goes through the one named limit, so one
    // ceiling stays one (Q-095).
    for route in &config.firewall.routes {
        let Some(rated) = route.rated() else { continue };
        let carriage = Carriage::of(route);
        for (from, to) in pairs(config, &route.from.value, &route.to.value) {
            for way in Way::BOTH {
                if rated.way(way).is_none() {
                    continue;
                }
                out.extend(through(
                    way,
                    (&from.name, &to.name),
                    &carriage,
                    (&route_limit(route, way), "what this entry permits"),
                ));
            }
        }
    }

    if out.is_empty() {
        return String::new();
    }
    format!(
        "\n\t\t# How much crosses, before what crosses: above the state check, so\n\
         \t\t# that a limit counts every packet rather than the first of each\n\
         \t\t# conversation. Each way on its own -- what a network sends, and the\n\
         \t\t# replies it gets -- and each limit on its own; the strictest bites\n\
         \t\t# first.\n{}",
        out.concat()
    )
}

/// The rules that count one way of one pair through a named limit: one per
/// protocol carried.
///
/// The way out is matched as the route's own rules match it; the way back by
/// what conntrack recorded of how the conversation began -- to which port --
/// because a reply does not carry it as its own.
fn through(
    way: Way,
    (from, to): (&str, &str),
    carriage: &Carriage,
    (name, what): (&str, &str),
) -> Vec<String> {
    match way {
        Way::Egress => carriage
            .sent()
            .into_iter()
            .map(|carried| {
                format!(
                    "\t\tiifname \"{from}\" oifname \"{to}\" {carried} limit name \"{name}\" \
                     drop\t# {what}, egress\n"
                )
            })
            .collect(),
        Way::Ingress => carriage
            .replied()
            .into_iter()
            .map(|carried| {
                format!(
                    "\t\tiifname \"{to}\" oifname \"{from}\" ct direction reply {carried} limit \
                     name \"{name}\" drop\t# {what}, ingress\n"
                )
            })
            .collect(),
    }
}

/// Put `item` at the end of `list` unless it is there already: each once, in
/// the order it was first named.
fn once<T: PartialEq>(list: &mut Vec<T>, item: T) {
    if !list.contains(&item) {
        list.push(item);
    }
}

/// What a route carries: every TCP and UDP port and an echo (Q-255), or the
/// ports it names by protocol, in the order it names them.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Carriage {
    every: bool,
    tcp: Vec<u16>,
    udp: Vec<u16>,
}

impl Carriage {
    fn of(route: &Route) -> Self {
        let carried = openings::carried(route);
        let mut carriage = Self {
            every: carried.is_none(),
            tcp: Vec::new(),
            udp: Vec::new(),
        };
        for (protocol, number) in carried.into_iter().flatten() {
            match protocol {
                Protocol::Tcp => carriage.tcp.push(number),
                Protocol::Udp => carriage.udp.push(number),
            }
        }
        carriage
    }

    /// The protocols and ports in the way out, by the packet's own ports.
    fn sent(&self) -> Vec<String> {
        self.clauses("icmp type echo-request", |protocol, ports| {
            format!("{protocol} dport {{ {ports} }}")
        })
    }

    /// The same in the way back, by the port the conversation began to.
    fn replied(&self) -> Vec<String> {
        self.clauses("icmp type echo-reply", |protocol, ports| {
            format!("meta l4proto {protocol} ct original proto-dst {{ {ports} }}")
        })
    }

    fn clauses(&self, echo: &str, written: impl Fn(&str, &str) -> String) -> Vec<String> {
        if self.every {
            // No ports named means any TCP or UDP port and an echo, which
            // asks whether the other side is there (Q-255) -- and nothing
            // else, which is what "everything else is forbidden in
            // principle" looks like when it is written down rather than
            // assumed.
            return vec!["meta l4proto { tcp, udp }".to_owned(), echo.to_owned()];
        }
        [("tcp", &self.tcp), ("udp", &self.udp)]
            .into_iter()
            .filter(|(_, ports)| !ports.is_empty())
            .map(|(protocol, ports)| {
                let ports: Vec<String> = ports.iter().map(u16::to_string).collect();
                written(protocol, &ports.join(", "))
            })
            .collect()
    }
}

/// The named limits the rates are, each way, declared once in the table and
/// used by every rule that counts through them.
fn named_limits(config: &Config) -> String {
    let mut declared: Vec<(String, String)> = Vec::new();
    let mut declare = |name: String, rate: Option<&Spanned<Rate>>| {
        if let Some(rate) = rate {
            declared.push((name, nft_named_limit(&rate.value)));
        }
    };
    for network in &config.networks {
        if let Some(rated) = network.rated() {
            for way in Way::BOTH {
                declare(network_limit(&network.name.value, way), rated.way(way));
            }
        }
    }
    for route in &config.firewall.routes {
        if let Some(rated) = route.rated() {
            for way in Way::BOTH {
                declare(route_limit(route, way), rated.way(way));
            }
        }
    }
    declared
        .into_iter()
        .fold(String::new(), |mut out, (name, limit)| {
            let _ = writeln!(out, "\tlimit {name} {{\n\t\t{limit}\n\t}}\n");
            out
        })
}

/// What each link between sites (Q-274) forwards, written to `out`: what
/// this end's networks send to the other site's, and what the other site's
/// send to them -- by address, as the tunnel lets in nothing else from the
/// other end.
fn links_forwarding(config: &Config, out: &mut String) {
    for link in &config.links {
        let theirs = link.peer.carries.join(", ");
        let _ = writeln!(
            out,
            "\n\t\t# The link {} to {}: its networks and these, both ways.",
            link.name, link.peer.name
        );
        for own in &link.sends {
            let _ = writeln!(
                out,
                "\t\tiifname \"{own}\" oifname \"{}\" ip daddr {{ {theirs} }} accept\n\
                 \t\tiifname \"{}\" oifname \"{own}\" ip saddr {{ {theirs} }} accept",
                link.name, link.name
            );
        }
    }
}

/// What a member of a cluster (decision 0148) forwards, written to `out`:
/// its pods reach each other -- on this machine, across its bridge, and on
/// the others, through the pods' tunnel -- and the API servers of the other
/// members, which a pod asks by the cluster's own service address. Nothing
/// else: where else a pod may go is a policy of the cluster's (roadmap
/// M5.13). Nothing for a machine of no cluster.
fn pods_forwarding(config: &Config, out: &mut String) {
    if let Some(cluster) = &config.cluster {
        let others: Vec<&str> = cluster
            .others(&config.name.value)
            .map(|member| member.address.as_str())
            .collect();
        // Across the pods' interfaces alone -- their bridge, their own and
        // their tunnel -- each pair its rule: a pattern in an anonymous set
        // is no form every nft of a member reads.
        let said = |names: &[String]| match names {
            [one] => format!("\"{one}\""),
            several => {
                let several: Vec<&str> = several.iter().map(String::as_str).collect();
                named(&several)
            }
        };
        let _ = writeln!(
            out,
            "\n\t\t# The cluster {}'s pods, to each other.",
            cluster.name
        );
        for (from, to) in pods_crossings() {
            let _ = writeln!(
                out,
                "\t\tiifname {} oifname {} ip saddr {POD_RANGE} ip daddr {POD_RANGE} accept",
                said(&from),
                said(&to)
            );
        }
        if !others.is_empty() {
            let _ = writeln!(
                out,
                "\t\t# And to the other members' API servers.\n\
                 \t\tiifname \"{PODS_BRIDGE}\" oifname \"{}\" ip saddr {POD_RANGE} ip daddr {{ {} }} \
                 tcp dport {} accept",
                cluster.network,
                others.join(", "),
                atomos_config::project::API_PORT
            );
        }
    }
}

/// What may cross between networks, as the forward chain says it.
///
/// Every route is a **permission** and nothing here denies (§11b, and the
/// schema's own argument): an entry naming `ports` permits less than one that
/// does not, and cannot permit more. So there is no precedence to get
/// wrong and nothing to reconcile while debugging.
fn forwarding(config: &Config) -> String {
    let mut out = String::new();

    // A connection forwarded out over a PPPoE session is told how large a
    // segment fits the line, as it starts: the session carries eight bytes of
    // its own in every frame, so a full Ethernet segment does not fit, and a
    // path that drops the message saying so stalls the connection instead
    // (Q-112: what the provider's line needs, done without being asked).
    let mut clamped: Vec<&str> = Vec::new();
    for route in &config.firewall.routes {
        let to = route.to.value.as_str();
        let dials = config
            .networks
            .iter()
            .any(|network| network.name.value == to && network.dials());
        if dials && !clamped.contains(&to) {
            clamped.push(to);
            let _ = writeln!(
                out,
                "\n\t\t# Out over the PPPoE session {to}: segments that fit its line.\n\
                 \t\toifname \"{to}\" tcp flags syn tcp option maxseg size set rt mtu"
            );
        }
    }

    for route in &config.firewall.routes {
        let (from, to) = (&route.from.value, &route.to.value);
        let _ = writeln!(out, "\n\t\t# {from} to {to}, and only what this says.");

        for (from, to) in pairs(config, from, to) {
            for carried in Carriage::of(route).sent() {
                let _ = writeln!(
                    out,
                    "\t\tiifname \"{}\" oifname \"{}\" {carried} accept",
                    from.name, to.name
                );
            }
        }
    }

    links_forwarding(config, &mut out);
    pods_forwarding(config, &mut out);

    // A network's clients are kept apart (Q-492) -- WireGuard's peers among
    // them, on the network's own interface or beside its wire (Q-017): one
    // reaches another through this machine only on what a machine of the
    // project there opens to the network, at its address; everything else
    // one sends another is dropped, its sender counted. What a wire's switch
    // carries between them never comes here.
    let hairpins = atomos_config::openings::hairpins(config);
    for network in config
        .networks
        .iter()
        .filter(|network| network.keeps_clients_apart())
    {
        let own = &network.name.value;
        let on = interfaces(config, &[network]);
        let _ = writeln!(out, "\n\t\t# {own}'s clients are kept apart.");
        let mut let_through = false;
        for hairpin in hairpins.iter().filter(|hairpin| &hairpin.network == own) {
            let_through = true;
            let _ = writeln!(
                out,
                "\t\t# {} at {}: {}.\n\t\tiifname {on} oifname \"{own}\" {} accept",
                hairpin.machine,
                hairpin.address,
                hairpin.because,
                hairpin.matched()
            );
        }
        let _ = writeln!(
            out,
            "\t\t# {} from one client to another: dropped, its sender counted.\n\
             \t\tiifname {on} oifname {on} update @{} {{ ip saddr counter }} drop",
            if let_through {
                "Anything else"
            } else {
                "Anything"
            },
            peer_attempts_set(own)
        );
    }
    // Where the network says its clients reach each other, `isolation: none`
    // (Q-199), they do.
    for network in &config.networks {
        if network.role.value != Role::Provider || network.keeps_clients_apart() {
            continue;
        }
        let own = &network.name.value;
        let _ = writeln!(
            out,
            "\n\t\t# {own}'s clients reach each other.\n\
             \t\tiifname \"{own}\" oifname \"{own}\" accept"
        );
        if let Some(tunnel) = config.beside(network) {
            let _ = writeln!(
                out,
                "\t\t# And its WireGuard peers, beside its wire, are among them.\n\
                 \t\tiifname \"{tunnel}\" oifname \"{tunnel}\" accept\n\
                 \t\tiifname \"{tunnel}\" oifname \"{own}\" accept\n\
                 \t\tiifname \"{own}\" oifname \"{tunnel}\" accept"
            );
        }
    }
    out
}

/// The address translation a route to the outside needs.
///
/// A machine that routes to a network the internet is behind has to
/// translate, reaching in or not (Q-330): the router beyond it knows nothing
/// of the networks behind this machine. The rule names the interface rather
/// than an address: a public address changes, and a rule that named one
/// would be stale the moment it did (master prompt section 12).
fn translation(config: &Config) -> String {
    let mut out = String::new();
    let outward = filtering::translated(config);

    if outward.is_empty() {
        return out;
    }

    let _ = writeln!(out, "\n\tchain translation {{");
    let _ = writeln!(
        out,
        "\t\ttype nat hook postrouting priority srcnat; policy accept;\n"
    );
    // Here, not before the tracker: the timeout object binds only to an
    // entry the tracker has made and not yet confirmed, and a chain of
    // this hook sees each new connection once, whichever path it took.
    let _ = writeln!(
        out,
        "\t\t# A connection that leaves as this machine, remembered idle for as\n\
         \t\t# long as RFC 5382 asks of a translator; every other connection the\n\
         \t\t# kernel's five days.\n\
         \t\toifname {} ct timeout set \"{TRANSLATED}\"\n",
        named(&outward)
    );
    for network in outward {
        let _ = writeln!(
            out,
            "\t\t# What leaves through {network} leaves as this machine.",
        );
        let _ = writeln!(out, "\t\toifname \"{network}\" masquerade");
    }
    let _ = writeln!(out, "\t}}");
    out
}

#[cfg(test)]
mod tests {
    //! What an integration test cannot reach: what happens when the ruleset
    //! template and the context disagree.

    use super::{BASELINE, Expiry, IDLE, NEW_KEPT, OWN_KEPT, SLOTS, nft_time, once, ruleset};

    #[test]
    fn a_set_s_expired_elements_are_collected_every_tenth_of_its_timeout() {
        assert_eq!(
            IDLE.lines(),
            "\t\tflags dynamic,timeout\n\t\ttimeout 10m\n\t\tgc-interval 1m\n"
        );
        assert!(
            NEW_KEPT
                .lines()
                .ends_with("\t\ttimeout 1m\n\t\tgc-interval 6s\n")
        );
        assert!(
            OWN_KEPT
                .lines()
                .ends_with("\t\ttimeout 5d\n\t\tgc-interval 12h\n")
        );
        // A tenth of a timeout under ten seconds is less than a second:
        // collected every second, the kernel's own interval, never at none.
        assert!(
            Expiry(5)
                .lines()
                .ends_with("\t\ttimeout 5s\n\t\tgc-interval 1s\n")
        );
    }

    #[test]
    fn a_time_is_written_in_the_largest_unit_that_holds_it_whole() {
        for (seconds, written) in [
            (432_000, "5d"),
            (43_200, "12h"),
            (600, "10m"),
            (90, "90s"),
            (6, "6s"),
            (0, "0s"),
        ] {
            assert_eq!(nft_time(seconds), written);
        }
    }

    #[test]
    fn a_name_or_a_port_is_listed_once_in_the_order_it_was_first_named() {
        let mut ports: Vec<u16> = Vec::new();
        for port in [443, 80, 443, 22, 80] {
            once(&mut ports, port);
        }
        assert_eq!(ports, [443, 80, 22]);
        let mut names: Vec<String> = Vec::new();
        for name in ["\"lan\"", "\"lan-wg\"", "\"lan\""] {
            once(&mut names, name.to_owned());
        }
        assert_eq!(names, ["\"lan\"", "\"lan-wg\""]);
    }

    #[test]
    fn the_dhcp_limit_per_client_is_the_xdp_program_s() {
        // Decision 0086: the program in front of the stack lets a known
        // client through at the rate the ruleset means, its burst too.
        // Technique: equivalence of two independent tables (oracle: the
        // XDP program's own budget, which the kernel enforces first).
        use atomos_ingress::xdp::budgets::{Budget, Class, Scope, rate};
        let program = rate(Budget {
            class: Class::Dhcp,
            scope: Scope::Source,
        })
        .expect("a budget per client");
        let limit = atomos_config::openings::DHCP;
        assert_eq!(
            (
                u64::from(limit.rate.get()),
                u64::from(limit.per.seconds()),
                u64::from(limit.burst.get()),
                limit.by
            ),
            (
                program.frames,
                program.seconds,
                program.burst,
                atomos_config::openings::Source::Hardware
            )
        );
    }

    #[test]
    fn a_slot_the_context_does_not_hold_stops_the_build_with_the_name_in_it() {
        // The state the module is written to make impossible, reached directly:
        // the template names something nobody set. Before decision 0014 this
        // left the word in the ruleset and nftables read it as a rule.
        let error = ruleset("{{ sets }}\n", &atomos_template::Context::new())
            .expect_err("a name nobody set");
        let said = error.to_string();
        assert!(said.contains("firewall"), "{said}");
        assert!(said.contains("could not be rendered"), "{said}");
    }

    #[test]
    fn the_baseline_names_exactly_the_slots_a_step_carries() {
        // The two lists are one list, and this is what says so: a slot in the
        // ruleset that no step fills is a build that stops, and a slot in a step
        // that the ruleset ignores is a value nobody uses.
        let mut context = atomos_template::Context::new();
        for slot in SLOTS {
            assert!(
                BASELINE.contains(&format!("{{{{ {slot} }}}}")),
                "the ruleset does not use {slot}"
            );
            context.set(*slot, String::new());
        }
        let empty = ruleset(BASELINE, &context).expect("every slot is filled");
        assert!(
            !empty.contains("{{"),
            "nothing is left unrendered:\n{empty}"
        );
        assert!(empty.contains("policy drop;"), "{empty}");
    }

    /// The scan service's browse in a whole ruleset, as the plan carries it
    /// where the machine runs the service: what no integration test can
    /// reach while the Desktop root does not take the service (roadmap
    /// M22.130), for the module writes it only there.
    mod browsing {
        use atomos_modulekit::material::Generated;
        use atomos_modulekit::module::Module as _;

        use super::super::{Browse, Firewall, browse, rendered};

        /// A desktop session for Ada, which runs the scan service once the
        /// Desktop root takes it.
        const DESKTOP: &str = "target: vm\nusers:\n  - name: ada\n    service: false\n    \
                               shell: /bin/bash\ndesktop:\n  users: [ada]\n";

        /// A desktop machine's ruleset with the scan service's browse in it.
        /// Not held to the proof before the version: its reader takes no set
        /// of an address and a port yet, which roadmap M22.130 teaches it
        /// before the service is carried; nftables takes it, by
        /// `the_scan_service_s_browse_is_answered_through_the_ruleset`.
        fn written() -> String {
            let config = atomos_config::recommended::on("domain: home.arpa\n", DESKTOP)
                .expect("the configuration reads");
            let browse = browse(true);
            let step = Firewall
                .steps(&config, &Generated::default())
                .expect("its steps")
                .remove(0)
                .with("browse_sets", browse.sets)
                .with("browse_asked", browse.asked)
                .with("browse_answers", browse.answers);
            rendered(&step).expect("rendered")
        }

        /// Requirement: the answers to the scan service's browse reach it,
        /// and nothing else of multicast DNS does (decision 0224): the
        /// address and port a question of the service's account went to a
        /// group from, kept for the browse's window, and only what comes to
        /// them from port 5353 of the local networks; where the machine does
        /// not run the service, nothing of it. Technique: equivalence
        /// partitioning -- a machine that runs the service and one that does
        /// not. Oracle: RFC 6762 section 6.7 (a legacy unicast query is
        /// answered by unicast to its source address and port, from port
        /// 5353), the service's own lists of the local networks and the
        /// groups, and the service's account by its name; that nftables
        /// takes the rules is `the_scan_service_s_browse_is_answered_through_the_ruleset`'s.
        #[test]
        fn the_scan_service_s_browse_is_answered_and_nothing_else_of_multicast_dns() {
            assert_eq!(browse(false), Browse::default());
            let written = written();
            for line in [
                "\tset scans.asked {\n\t\ttype ipv4_addr . inet_service\n\t\tsize 240\n\
                 \t\tflags dynamic,timeout\n\t\ttimeout 1500ms\n\t\tgc-interval 10s\n\t}\n",
                "\tset scans.asked.6 {\n\t\ttype ipv6_addr . inet_service\n\t\tsize 240\n\
                 \t\tflags dynamic,timeout\n\t\ttimeout 1500ms\n\t\tgc-interval 10s\n\t}\n",
                "\t\tmeta skuid \"atomos-scand\" ip daddr 224.0.0.251 udp dport 5353 update \
                 @scans.asked { ip saddr . udp sport }\n",
                "\t\tmeta skuid \"atomos-scand\" ip6 daddr ff02::fb udp dport 5353 update \
                 @scans.asked.6 { ip6 saddr . udp sport }\n",
                "\t\tudp sport 5353 ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, \
                 100.64.0.0/10, 169.254.0.0/16 } ip daddr . udp dport @scans.asked accept\n",
                "\t\tudp sport 5353 ip6 saddr { fc00::/7, fe80::/10 } ip6 daddr . udp dport \
                 @scans.asked.6 accept\n",
            ] {
                assert!(written.contains(line), "{line:?} in:\n{written}");
            }
            // Asked in the output chain, answered in the input chain: each
            // after its chain's hook, the answers after the tracker's own.
            let output = written.find("hook output priority filter").expect("output");
            let input = written.find("hook input priority filter").expect("input");
            let asked = written.find("update @scans.asked {").expect("asked");
            let answered = written.find("@scans.asked accept").expect("answered");
            let tracked = written.find("ct state invalid drop").expect("tracked");
            assert!(output < asked, "{written}");
            assert!(
                input < tracked && tracked < answered && answered < output,
                "{written}"
            );
        }

        /// Requirement: a set of the browse never refuses a browse for want
        /// of room. Technique: boundary value -- every address and port a
        /// process's browses can ask from, at their most, before the kernel
        /// collects what expired, twice over -- for both sets, IPv4's and
        /// IPv6's. Oracle: `atomos_mdns::browse::QUERIES_A_SECOND`, the
        /// bound on a process's datagrams of queries a second, each asking
        /// from one address and port at most, and the set's own timeout and
        /// collection's interval as the ruleset says them, read in nft(8)'s
        /// units of time.
        #[test]
        fn a_set_of_the_browse_holds_twice_every_port_asked_from_until_it_is_collected() {
            let written = written();
            for set in ["scans.asked", "scans.asked.6"] {
                let declared = |key: &str| -> &str {
                    written
                        .split(&format!("set {set} {{"))
                        .nth(1)
                        .and_then(|declaration| {
                            declaration
                                .lines()
                                .take_while(|line| line.trim() != "}")
                                .find_map(|line| line.trim().strip_prefix(key))
                        })
                        .unwrap_or_else(|| panic!("{key} of {set} in:\n{written}"))
                };
                let held: u64 = declared("size ").parse().expect("a count");
                let kept =
                    milliseconds(declared("timeout ")) + milliseconds(declared("gc-interval "));
                let asked = u64::try_from(atomos_mdns::browse::QUERIES_A_SECOND).expect("a count")
                    * kept.div_ceil(1000);
                assert!(
                    held >= 2 * asked,
                    "{set}: {held} elements for twice {asked}"
                );
            }
        }

        /// A span of time as nft(8) writes one -- numbers each with its
        /// unit, `d`, `h`, `m`, `s` or `ms`, `1s500ms` say -- in
        /// milliseconds.
        fn milliseconds(said: &str) -> u64 {
            let mut total = 0;
            let mut rest = said;
            while !rest.is_empty() {
                let digits = rest
                    .find(|c: char| !c.is_ascii_digit())
                    .unwrap_or(rest.len());
                let number: u64 = rest[..digits]
                    .parse()
                    .unwrap_or_else(|_| panic!("{said:?}"));
                rest = &rest[digits..];
                let unit = rest
                    .find(|c: char| c.is_ascii_digit())
                    .unwrap_or(rest.len());
                let (_, scale) = [
                    ("d", 86_400_000),
                    ("h", 3_600_000),
                    ("m", 60_000),
                    ("s", 1_000),
                    ("ms", 1),
                ]
                .into_iter()
                .find(|(name, _)| *name == &rest[..unit])
                .unwrap_or_else(|| panic!("no unit of time in {said:?}"));
                total += number * scale;
                rest = &rest[unit..];
            }
            total
        }

        /// Requirement: a responder's unicast answer to the scan service's
        /// browse reaches the port the browse asked from, and nothing else
        /// from port 5353 does (decision 0224, RFC 6762 section 6.7), over
        /// IPv4 and over IPv6. Technique: partition -- each family, and the
        /// scan service's account the uid that asks or another, the control
        /// -- as a packet test through the ruleset as it is written where
        /// the machine runs the service, loaded between two network
        /// namespaces of a user namespace of the test's own: over IPv4 from
        /// a private address to `224.0.0.251`, over IPv6 from a link-local
        /// one to `ff02::fb`, each answered from port 5353 of the
        /// responder's address of the same kind (`@scans.asked`,
        /// `@scans.asked.6`). Oracle: observation -- what the browse's and a
        /// stranger's sockets receive, read from the kernel; where the
        /// account asks, the answer and not the stranger, and where another
        /// does, neither -- so the opening is what lets the answer in.
        #[test]
        #[ignore = "an oracle: needs nftables, ip, nsenter, python3, mount and IPv6, and the mechanism stage runs it"]
        fn the_scan_service_s_browse_is_answered_through_the_ruleset() {
            let written = written();
            let asked = |uid: u32| {
                let directory = tempfile::Builder::new()
                    .prefix("firewall-browse-")
                    .tempdir()
                    .expect("a directory of the test's own");
                let ruleset = directory.path().join("ruleset.conf");
                std::fs::write(&ruleset, &written).expect("a writable temporary directory");
                let accounts = directory.path().join("passwd");
                std::fs::write(
                    &accounts,
                    format!("atomos-scand:x:{uid}:{uid}::/nonexistent:/usr/sbin/nologin\n"),
                )
                .expect("a writable temporary directory");
                let pipes = directory.path().join("pipes");
                std::fs::create_dir(&pipes).expect("a directory of the test's own");
                let script = concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/tests/fixtures/firewall/browse.sh"
                );
                let asked = atomos_testkit::run::command("timeout")
                    .args([
                        "60",
                        "unshare",
                        "--map-root-user",
                        "--net",
                        "--mount",
                        "sh",
                        script,
                    ])
                    .arg(&ruleset)
                    .arg(&accounts)
                    .arg(&pipes)
                    .output()
                    .expect("timeout, unshare and sh are installed");
                format!(
                    "{}{}",
                    String::from_utf8_lossy(&asked.stdout),
                    String::from_utf8_lossy(&asked.stderr)
                )
            };
            // The browse asks as the namespace's root.
            let said = asked(0);
            for family in ["IPv4", "IPv6"] {
                assert!(
                    said.contains(&format!("answer over {family}: answer\n"))
                        && said.contains(&format!("stranger over {family}: nothing\n")),
                    "{family}: {said}\n--- the ruleset ---\n{written}"
                );
            }
            // Another account's question opens nothing.
            let said = asked(1);
            for family in ["IPv4", "IPv6"] {
                assert!(
                    said.contains(&format!("answer over {family}: nothing\n"))
                        && said.contains(&format!("stranger over {family}: nothing\n")),
                    "{family}: {said}"
                );
            }
        }
    }
}
