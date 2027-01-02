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
//! ([Q-034](../../../../docs/QUESTIONS.md)): the rule is complete but for the
//! binding, exactly like the connection profile it goes with.
//!
//! ## What the baseline says, and why each line is in it
//!
//! | | |
//! | --- | --- |
//! | `policy drop` on input and forward | §12: the default is closed, and opening something is an explicit act |
//! | `ct state established,related accept` | A reply to something this machine asked for. nftables needs this said; systems that do it invisibly are systems where nobody knows it is happening |
//! | `ct state invalid drop` | A packet that belongs to no conversation and claims to belong to one |
//! | `iifname "lo" accept` | The machine talking to itself, which is most of what a service does |
//! | `meta nfproto ipv6 iifname != @ipv6.links drop`, in `boundary`, prerouting at -500, before the reassembly; `set ipv6.links` | IPv6 is taken on the links of one set ([`ipv6::LINKS`]) and on no other interface: written with those of the networks this machine joins, as a client, that somebody else runs, which no route of its own leads from or to and the internet does not reach into (A-6, [`ipv6::permitted`]); on a machine with a desktop, a link joined at run time on a network nobody named is to be added by the firewall's owner (roadmap M21.19, M21.31, not built yet), never the loopback or a network the configuration names; on every other the set is declared constant, nothing joining a link there. What it serves, switches or routes is IPv4's alone (F06, Q-570). Empty, all of IPv6 is dropped. The per-link `disable_ipv6` is the Network Manager's, by whose network the link is on; this holds the boundary beside it. Dropped before the kernel reassembles fragments, so a fragment from such a link is never held. The rest of IPv6's rules are written only where a link may take IPv6 ([`ipv6::taken_anywhere`]): a machine whose set is constant and empty carries the boundary alone (REQ-FIREWALL-159) |
//! | `ip saddr { 127.0.0.0/8, 224.0.0.0/3 } drop`, in `early` | The loopback's addresses and multicast from anywhere else: CIS's anti-spoofing rule, which holds whatever sets `route_localnet` -- before the connection tracker, and for what crosses as well |
//! | `ip6 saddr :: ip6 daddr != ff02::/16 drop`, in `early`, where IPv6 is on | The unspecified source but for a neighbour's duplicate address detection and listener reports on the link. The loopback's address and multicast as sources Linux drops over IPv6 as it takes a packet in, before any hook (`ip6_rcv_core`, RFC 4291 2.5.3), so the IPv4 rule above has no IPv6 twin |
//! | `fib saddr . mark . iif oif missing drop`, in `early` | Strict reverse-path filtering; loose on a tunnel. Where there are several ways out, what arrives by one is marked for the lookup to ask that one's table (Q-272). Over IPv6 strict wherever it is on, as no tunnel carries it |
//! | TCP flags no stack sends, dropped in `early` | A scan's or a flood's, before the tracker looks them up |
//! | `limit name "handshakes.<network>.tcp<port>" notrack`, then `synproxy`, for each TCP opening on a network the internet reaches into, but the backup's endpoint, which one address alone reaches | Under a flood, a handshake answered with a cookie before the tracker keeps anything of it: a flood of forged SYNs fills no table (measurement 0097). Below the threshold, tracked as any other, with every option the client offered. Each threshold is a named limit of the least table's, which `atomos-firewall` sizes to the table in force as it loads the ruleset ([`rules::threshold`], the one place it is worked out) |
//! | `iifname "lo" tcp dport <port> ... update @proven.tcp<port> { ip saddr limit rate over <rate> } ...`, once for each port the SYN proxy answers; and where the port is no administrators' way in, `ip saddr @refused.tcp<port> counter reject with tcp reset` before the proxy | A handshake the proxy checked is counted once, whatever way it came by (`proven`); past the ceiling its address is refused at its next SYN, where its client sees it, for as long as the burst takes to come back -- on an administrators' way in nothing is remembered, and each handshake past the ceiling is dropped alone (decision 0465) |
//! | `tcp sport <port> tcp flags & (fin\|syn\|rst\|ack) == syn\|ack tcp window 0 notrack tcp window set 1`, in `early_output`, for each port the SYN proxy answers | The proxy's own answer, a SYN-ACK of no window that no listener sends, kept from the tracker as the SYN it answers was: tracked, it meets the entry a client's earlier connection from the same port left, closed, whose offsets shift the cookie, and the client is never handed on (measurement 0354). And given a window of one byte: a client that speaks first and lost its handshake ACK, or whose SYN the proxy sends the server was lost, sends a byte there, which carries its cookie as the proxy checks it, and is handed on, where at none it hangs (measurement 0354, section 6) |
//! | `udp dport <port> notrack`, and its answers in `early_output`, for `WireGuard` on a network the internet reaches into | A forged datagram is no entry of the table. Each sender's handshakes are counted by what the datagram carries (`@th,64,32 0x1000000`, an initiation), since no new conversation can be told of an untracked port; `WireGuard`'s own limiter stays behind it |
//! | `udp sport <port> @th,64,32 0x2000000 update @<set>.answers { ip daddr limit rate over ... } drop`, then `update @<set>.answered { ip daddr }` for its responses and its own initiations, in `output`; and `ip saddr != @<set>.answered` (and `!= @<set>.fixed`, a link's other end's fixed address) before the count of what arrives, each over IPv6 too | Who `WireGuard` has answered, or dials, has shown it holds its address, and is counted on what `WireGuard` sends it -- which only a holder of a peer's key spends -- never on what anybody sends in its name: a forger's storm in a peer's name silenced the peer (attack-r9-1). A sender never answered is counted on what it sends, as before. Its cookie replies, `@th,64,32 0x3000000`, which under load go to whatever address an initiation claims, are counted per address in `@<set>.cookies`, apart from the answers, and record nothing. See `senders::answered` |
//! | `ct state new update @<set>.begun { ip saddr limit rate over 68/second burst 1024 packets } ct mark set ct mark \| 0x20000000`, then `ct mark & 0x20000000 == 0x20000000 limit rate 10/second log prefix "atomos-forged ..."` and `... counter name "forged.<set>" drop`, before the count of a TCP opening's connections | The handshakes one address begins there, at the SYN: a guard of the connection table, which keeps an entry for each until it completes -- the SYN proxy's threshold of one opening of the least table, never met by a client (attack-r9-1). An endpoint one partner alone reaches -- the backup's, the DHCP failover's -- may begin as many as the table bears of one client, 8,192. A SYN past it is an attack in the address's name, never its fault: said in the kernel's log with the address, counted, dropped. What stays: a forger past it keeps the address from beginning new connections there while forging lasts; those that stand are untouched |
//! | `ct mark & 0x80000000 == 0x80000000 drop`, then `meta nfproto ipv4 ct state established ct direction original ct expiration > 1m ct mark & 0x40000000 == 0x00000000 ct mark set ct mark \| 0x40000000 update @<set> { ip saddr limit rate over ... } ct mark set ct mark \| 0x80000000 reject with tcp reset`, and over IPv6, for each TCP opening | A connection counted once, at its first packet after its handshake, whose SYN-ACK its sender answered at the address it claimed: a forged SYN spends nothing of the address's holder's ceiling (attack-r9-1). Over the ceiling the connection is refused with a reset, which closes the tracker's entry within ten seconds, and the rest of it dropped: dropped alone, the entry would stand established five days. See `senders::guards` |
//! | `ct timeout set "translated"`, in `translation` before each `masquerade`: after the tracker, which a timeout object needs | A connection this machine translates is remembered idle for 2 h 4 min (RFC 5382); every other for the kernel's five days |
//! | `ip saddr @own.<way out> meta mark set <table>`, in `ways_out`, where there are several | What this machine sends from its address on one way out leaves by that one, its address learnt as what arrives asks for it (Q-272) |
//! | `ip saddr @bogons drop`, on a network the internet reaches into | A new conversation from an address no internet sender has (RFC 6890), where this machine's own address is one the internet routes to |
//! | `ct state new ip6 saddr @bogons.6 ip6 daddr != @bogons.6 drop`, where IPv6 is on | The same over IPv6: the IANA IPv6 special-purpose registry's blocks that are not globally reachable, and all but the global unicast space (RFC 4291 2.4), to an address of this machine's the internet routes to ([`ipv6::BOGONS`]) |
//! | `icmpv6 type nd-router-advert ip6 hoplimit 255 ip6 saddr fe80::/10 accept`, `icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept`, `icmpv6 type mld-listener-query ip6 hoplimit 1 ip6 saddr fe80::/10 accept`, where IPv6 is on | What a host needs of `ICMPv6` to take part in an IPv6 network (RFC 4890 4.4.1): a router's advertisement, neighbour discovery and a multicast router's query, each from the link alone, which its hop limit proves (RFC 4861 6.1.2, 7.1.1, 7.1.2; RFC 3810 5). Every other `ICMPv6` message is dropped: what the tracker finds invalid -- a redirect (4.4.4) among it, as no conversation begins with one -- by the state check, uncounted, and the rest by the catch-all, counted: an echo, as over IPv4 on a network the machine does not serve (Q-255, A-6 against RFC 4890 4.4.1's recommendation), among them ([`ipv6::ESSENTIALS`]) |
//! | Fragments to this machine dropped before reassembly, where none is needed, over either family | On a network where nothing it runs or translates takes one; over IPv6 whether IPv6 is on there or not, as the boundary in `early` comes after reassembly |
//! | `ip daddr @blocked.<feed> … drop`, in `blocked`, and `ip saddr @blocked.<feed> drop` in `screened`, on a machine that forwards for others | A new connection to or from an address a threat feed lists -- abuse.ch Feodo Tracker's botnet controllers, Spamhaus's hijacked netblocks -- dropped, counted, and what a client sends logged at most ten a second (decision 0092). The sets are declared empty and filled by `atomos-feeds-sets`, the loader, in one transaction |
//! | `limit rate 10/second burst 20 packets log prefix "atomos-dropped <hook>: "`, the last rule of `input` and of `forward` | What the chain's policy drops, logged before it is, ten a second at most, so that an administrator sees why a packet went missing without capturing one (M5.124, Q-561) |
//! | `ip saddr != @countries.<codes> … drop`, in `early`, for a service narrowed to countries | What the internet sends a public service from outside its countries, by DB-IP's database, before the tracker or the SYN proxy hears of it (decision 0092). The set is declared empty and filled from the image's floor of DB-IP's database, never the whole internet; the loader fills it again from a version believed |
//! | `ip saddr @unforwarded drop` and `ip daddr @unforwarded drop`, counted (`dropped.unforwarded`), in `forward` after the state check, on a machine that forwards | A new conversation to or from an address no router forwards: the IANA special-purpose registry's blocks that are not forwardable, the most specific block deciding (RFC 6890, RFC 3927 section 7; norms-r6), beside the martians `early` drops before the kernel sees them to log. The documentation's three blocks are forwarded, a departure written in docs/modules/firewall.md: a test plays the internet there |
//! | `meta nfproto ipv4 fib daddr type != { local, broadcast, multicast } meta l4proto { tcp, udp } th dport 53 update @dns.redirected.<network> { ip saddr counter }`, then the same `redirect`, in `redirection`, nat on prerouting, for each network whose names this machine serves | A client's question to port 53 of any resolver is answered by this machine's (roadmap M5.61): its filtering holds whatever resolver the client was told or chose, and each client is counted in a set of its own -- by a rule before the redirect's, so that a full set fails the count and never the redirect. `th dport 853 drop`, counted, in `forward`: DNS over TLS and over QUIC crosses to nobody, this machine alone answering there ([`atomos_config::egress`]) |
//! | `iifname <from> oifname <to> tcp dport { 23, 25, ... } log prefix "atomos-egress-denied <from>: "`, ten a second at most, and `counter name "egress.denied.<from>" drop`, in `forward` before the routes, for each route to a way out | The egress default (roadmap M5.124, Q-561): a route to the internet carries every port but mail between servers and the legacy protocols of a LAN, the protocol catalogue's families ([`atomos_config::protocols::DENIED_OUTWARD`]), but a route that names its ports carries those, a port of the denylist among them -- the exception is a route. Each drop said and counted for its network, a containment signal |
//! | `iifname <network> oifname <ways out> log prefix "atomos-egress-unrouted <network>: "`, ten a second at most, and `counter name "egress.unrouted.<network>" drop`, last in `forward` but the policy's log, for each network this machine serves that no route takes out | An egress attempt from a network without an internet route, said and counted for its network before the policy drops it: a containment signal (Q-561, decision 0161) |
//! | `icmp type echo-request accept`, on a network this machine serves | An echo, which is how a client asks whether the machine that gave it its address is there; counted per client, and never on a network the internet is behind (Q-255). On an end of a link between sites, the other end's echo through it (Q-274) |
//! | `ip saddr { <the other seats' addresses> } tcp dport { 2385, 2386 } accept`, on a machine whose image lays a seat of the sites' agreement group (`Config::laid_seat`; none until the members' certificates are issued) | The group's client and peer ports, to its other seats alone (`sites_group`, decision 0081 as amended 2026-12-31): from their own addresses, on whatever interface the reverse-path filter takes them from -- a link's other end over the link, a seat behind another site's router through it, a seat of the same site on the network they share. Who may speak there the sites' authorities say, by the certificate etcd asks of every client and peer |
//! | `update @<set>.seen { ip saddr }`, and over IPv6 `@<set>.6.seen` where it is on, in an opening, after its port | Accepted by recording the sender in a plain set beside its ceiling's: a full set takes no new sender and its ceiling then matches nothing, so the sender is refused rather than let through uncounted. Not on the network the internet reaches into, where forged senders would fill the set and a refusing one would take every public service away |
//! | `ip saddr <subnet>` and `ip6 saddr fe80::/10` in an opening, on a network the internet is behind and does not reach into | An inward service there is accepted from the network's own IPv4 subnet and, where IPv6 is on, its link's IPv6 neighbours alone (Q-330): behind a router that translates addresses, IPv4 is shielded and IPv6 often is not, and a machine never relies on somebody else's firewall alone. Every opening on a network IPv6 is on is the same opening over IPv6, with the same narrowing and its own ceiling |
//! | `meta skuid "atomos-scand" ip daddr 224.0.0.251 udp dport 5353 update @scans.asked { ip saddr . udp sport }` in `output`, and `udp sport 5353 ip saddr { <the local networks> } ip daddr . udp dport @scans.asked accept` in `input`, each over IPv6 too, on a machine with a desktop session | The answers to the scan service's browse (decision 0224): a responder answers a question from a port of the browse's own by unicast, from its address, to that port (RFC 6762 section 6.7), which the tracker ties to no question sent to a group. Let in for the address and port a question of the service's account went out from -- the account by its name, which nftables reads as a uid from the image's account database as the ruleset loads -- for the browse's window, from port 5353 of the local networks alone. Not by the socket's control group: nftables resolves its path as the ruleset loads, when the service its socket starts has none, and the ruleset would not load |
//! | `meta skuid "unbound" oifname <the ways out> ip daddr { <named> } meta l4proto { tcp, udp } th dport 53 accept`, then the same without the addresses logged with `atomos-in-the-clear unbound.service:` ten a second at most, and counted (`clear.unbound`) and dropped, in `output`, on a machine that runs its own resolver and has a way out | The resolver asks in the clear beyond the house the servers its configuration names for it -- the operator's where `dns.tls_name: none` says so, never the project's, which it asks over TLS alone (M5.132) -- and nobody else: a second wall behind its configuration, whose holes beneath its zones of a policy's once sent names to the root's servers in the clear (rootleak, 2026-12-26). By its account, which nftables reads as a uid from the image's account database as the ruleset loads: no other program's traffic, and nothing inside the house, is held. The proof before the version follows the output hook since (decision 0309, amended 2026-12-26) |
//! | `oifname "lo" tcp sport 8853 meta skuid != "unbound" drop` and its `udp` twin, then `oifname "lo" meta l4proto { tcp, udp } th dport 8853 meta skuid "atomos-resolver-tls" accept`, then the same port's connections' first packets' (`tcp flags & (syn\|ack) == syn`) `reject with tcp reset`, and its datagrams' of every other account the way their exchange began (`meta skuid != "atomos-resolver-tls" ct direction original`) `drop`, in `output`, on a machine that serves DNS over TLS | Unbound's port of the resolver's front takes the PROXY header its connections and its datagrams begin with from whoever sends them (measured on Unbound 1.26.3, 2026-12-28 and 2026-12-29; it listens there over UDP too, which no option of an interface's turns off): the front's account alone reaches it, by its name, as the scan service's above; every other account's connection is reset and its datagram dropped, root's among them, over IPv4 and IPv6; and what another account bound to the port while Unbound is down sends from it is dropped. What root or an account holding `CAP_NET_RAW` (Kea's, `_kea`, today) writes by a packet socket passes no output hook; for `127.0.0.1` it is a martian while `accept_local` and `route_localnet` are 0 on every interface (`dns:proxied_frames_martian/<setting>`). Loaded before Unbound opens the port (`atomos-firewall.service` before what brings the networks up, which `Requires=` and is `After=` it and is `Before=network.target`, and Unbound `After=network.target`) |
//! | *no other ICMP rule* | Any other ICMP from outside is not accepted. What an existing conversation needs -- a fragmentation notice, over IPv6 a Packet Too Big (RFC 8201) -- is already covered by `related`, which is why this is an absence rather than a rule |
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
//! ## Nobody switches it off while the machine runs
//!
//! Its unit holds the firewall ([`atomos_config::protection::held`]): a stop
//! by hand is refused, root's too, and an isolation leaves it loaded, by a
//! drop-in of its own ([`systemd::kept_on`]; decision 0086 as amended
//! 2026-12-24). A firewall is changed in the project, tested, then rolled
//! out; the machine's shutdown, reboot and an update's restart stop it as
//! before.
//!
//! ## The ruleset is a value, and its text is what a person is shown
//!
//! What this module derives is the ruleset as data (`atomos_ruleset`'s
//! value, roadmap M21.57): its tables, sets, limits, counters and chains,
//! each rule of typed terms with the comment that says why it is there. The
//! proof before the version evaluates that value, the step carries it in
//! the declaration `atomos-firewall` reads, and the owner loads it into the
//! kernel in one transaction. The text in nftables' language is the value
//! shown ([`atomos_ruleset::rules::shown`]): what a person reads, never read
//! back by a program.
//!
//! ## It installs what it needs
//!
//! `nftables` is not in anybody's `packages` list, and its tools are how a
//! person and the claims read the kernel's ruleset, so this module asks for
//! it (§5a, through [`crate::apt`]) in a step of its own: the ruleset's
//! step installs nothing and writes one file. A configuration that never
//! mentions a firewall still gets one, which is what "always on" means.

mod boundary;
mod browse;
mod crossing;
mod egress;
mod pods;
mod proof;
mod reach;
mod reserved;
mod resolver;
mod senders;
mod served;
mod table;
mod tunnels;
mod unit;

use atomos_config::expectations::Claimed;
use atomos_config::filtering::{self, PROXIED_WINDOW, WINDOW_SCALE};
use atomos_config::ipv6;
use atomos_config::machine::{NETWORK_MANAGER_UNIT, Subsystem};
use atomos_config::openings::{self, Limit, Of};
use atomos_config::schema::Config;
use atomos_config::schema::firewall::{
    AT_ONCE, CONCURRENT, CONNECTION_TABLE, Connections, PER_SECOND, Protocol, Route, Way,
    network_concurrent_set, network_limit, network_new_set, peer_attempts_set, route_limit,
};
use atomos_config::schema::networks::{Interface, Network};
use atomos_config::schema::units;
use atomos_firewall_interface::file::{PLACE, Written};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Asking, Error, Legacy, Module, ModuleId, Runs};
use atomos_modulekit::proofs::Kept;
use atomos_modulekit::step::Step;
use atomos_ruleset::rules::make::{self, ACCEPT, COUNTER, DROP, FRAGMENT, IPV6_FRAGMENT, NOTRACK};
use atomos_ruleset::rules::{
    self, AddressKind, Base, Chain, ChainKind, Counter, Field, Hook, Interval, Key, Match, Meter,
    Per, Policy, Rate, Rule, Ruleset, Set, Statement, Synproxy, Table, Term, TimedProtocol,
    TimedState, Timeout, Values, Verdict, families, protocols, states,
};
use atomos_yaml::Spanned;

use crate::apt::{self, Request};
use crate::networkmanager;
use crate::systemd::{self, Changed};
use crate::systemfile::{self, SystemFile};
use boundary::{ipv6_boundary, ipv6_links, neighbours};
use browse::browse;
use crossing::{forwarding, translation};
use pods::{POD_RANGE, PODS_BRIDGE, PODS_OWN, PODS_PREFIX, pods_crossings, pods_to_their_member};
use reach::Reach;
use senders::{IDLE, NEW_KEPT, answered, forged_counters, forgotten_ports, guards, refused};
use served::{sets, written};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("firewall");

/// What loads it at boot and holds it, the owner's unit laid here
/// ([`unit`]): the unit that holds the firewall
/// ([`atomos_config::protection::held`]).
const UNIT: &str = atomos_config::schema::firewall::RULESET_UNIT;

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
    /// Whether an IPv6 sender is counted by the /64 it is in rather than by
    /// its address: for an opening whose connections each address holds a
    /// few of -- the receiver's, whose socket takes so many from one
    /// address -- where one host's many addresses of its /64 (RFC 8981's
    /// temporary ones, or any it chooses) would be as many clients, each
    /// with its share of the connections.
    by_prefix: bool,
    /// Where a handshake's sender is counted on what `WireGuard` answers
    /// it, once it has answered it ([`openings::Counting::HandshakeBegunOrAnswered`]):
    /// a `WireGuard` access's and a link's.
    answered: Option<Answered>,
    /// How many handshakes one address may begin at once where its
    /// connections are counted ([`atomos_config::openings::Opening::handshakes_begun_at_once`]).
    begun_at_once: u32,
}

/// What the ruleset keeps of the senders a `WireGuard` port has answered
/// ([`answered`]): how many peers its device has, which its sets are sized
/// by, and the address a link's other end is reached at where that is
/// fixed, counted on its answers from the ruleset's load.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Answered {
    /// The peers of the device: an access's, or a link's one.
    peers: usize,
    /// A link's other end's fixed address.
    fixed: Option<core::net::Ipv4Addr>,
}

impl Answered {
    /// How many addresses the sets of the answered hold: room for each
    /// peer to be answered at [`ADDRESSES_A_PEER`] of them within
    /// [`ANSWERED_KEPT`]. A full set adds nothing: a peer it has no room
    /// for is counted on what it sends, as one never answered is.
    fn size(self) -> usize {
        self.peers.max(1) * ADDRESSES_A_PEER
    }
}

/// How many addresses one peer is answered at within [`ANSWERED_KEPT`], at
/// most, that the sets of the answered make room for: a laptop or a phone
/// moving between home, work, a train's network and a carrier's changing
/// addresses meets a few a day, and a branch office's line one; a week of
/// either is well under this.
const ADDRESSES_A_PEER: usize = 64;

/// How long an address `WireGuard` answered stays answered after the last
/// answer or initiation it sent there, in seconds: a week. A tunnel in use
/// renews it every two minutes (`REKEY_AFTER_TIME`), and one kept open by
/// keepalives as often; a peer away over a weekend or a few days' leave
/// comes back still answered, so that a forger who knows its address
/// cannot silence its first handshake back. Longer would keep an address a
/// peer has left -- a line's address the provider has handed somebody
/// else -- counted on its answers for longer, where its new holder, who has
/// no key, gets no answers. What it sends there is held by `WireGuard`
/// alone: an initiation whose first MAC is wrong costs a hash, and one
/// whose first MAC is right -- made with the machine's public key, which
/// every peer's file holds -- costs a key agreement, until `WireGuard`,
/// under load, answers each with a cookie and holds every address to its
/// own small rate (the residue of a flood, the manual's rate limits).
///
/// What stays: the sets are the ruleset's, which no boot keeps, an update's
/// reboot among them, so that a peer idle across one comes back unanswered
/// -- counted on what it sends, as one never answered is, until `WireGuard`
/// answers it again, and silenced meanwhile by a forger who knows its
/// address and keeps sending. Nothing of the kernel's survives a boot; a
/// load of the ruleset while the machine runs keeps a set's elements where
/// it is declared alike (`atomos-firewall`'s load, roadmap M21.57).
const ANSWERED_KEPT: Expiry = Expiry(7 * 24 * 60 * 60);

/// The ruleset every machine starts from, as the value the owner loads
/// (roadmap M21.57): one table, `inet atomos`, and in it the sets, limits,
/// counters and timeout policies its rules name, and its chains -- the IPv6
/// boundary and the fragments before reassembly, the early chains before
/// the connection tracker, the routing of what leaves by one of several
/// ways out, the input, forward and output chains, and address translation
/// on a machine that forwards.
///
/// Built of typed parts, not text: what the functions below give is each a
/// part of the value, in the order the table holds it, so that no rule is a
/// string another has to read back (decision 0309 as amended 2026-12-30).
/// Nothing in any of it names an address this machine is *handed*: a rule
/// that named a public IP would be stale the moment the address moved, and
/// there would be a window in which it was wrong (master prompt section
/// 12). An address the configuration gives it on a network it runs is as
/// fixed as the configuration, and a client's address is the operator's
/// own -- naming those is the point.
///
/// # Errors
///
/// [`Error::Unsupported`]: an address the configuration gives that is none
/// -- which its validation refuses before.
pub(super) fn ruleset(config: &Config) -> Result<Ruleset, Error> {
    let openings = openings(config);
    let browse = browse(atomos_config::schema::desktop::scans(config))?;
    let walled = resolver::walled(config)?;
    let mut egress = egress::egress(config)?;
    let mut table = Table {
        name: TABLE.to_owned(),
        line: 0,
        sets: Vec::new(),
        limits: Vec::new(),
        counters: Vec::new(),
        timeouts: Vec::new(),
        chains: Vec::new(),
    };
    table.sets.extend(sets(config, &openings));
    table.counters.extend(forged_counters(&openings));
    table.sets.extend(browse.sets);
    table.counters.extend(walled.counted);
    objects(config, &mut table)?;
    table.sets.append(&mut egress.sets);
    table.counters.append(&mut egress.counters);
    reputation(config, &mut table);
    table.sets.extend(ceiling_sets(config));
    table.limits.extend(named_limits(config));
    table.chains.push(ipv6_boundary());
    table.chains.extend(fragments(config));
    table.chains.push(chain(
        "early",
        Some(
            "What is dropped before the connection tracker looks at it, so that a\n\
             flood of it costs no entry in its table and no lookup: sources no\n\
             packet has, TCP flags no stack sends, and a source this machine would\n\
             not answer through the interface it came in on.",
        ),
        (Hook::Prerouting, RAW, Policy::Accept),
        early(config, &openings)?,
    ));
    table.chains.extend(early_output(config));
    table.chains.extend(ways_out(config));
    table.chains.push(chain(
        "input",
        None,
        (Hook::Input, FILTER, Policy::Drop),
        input(config, &openings, browse.answers)?,
    ));
    let redirection = egress.redirection.take();
    table.chains.push(chain(
        "forward",
        None,
        (Hook::Forward, FILTER, Policy::Drop),
        forward(config, egress)?,
    ));
    let mut sent = tunnels::carried(config, &["lo"])?;
    sent.extend(reserved::reserved(crate::unbound::reserved(config)));
    sent.extend(answered(config, &openings));
    sent.extend(browse.asked);
    sent.extend(walled.rules);
    table.chains.push(chain(
        "output",
        Some(
            "Outbound is allowed. What this machine says is its own business;\n\
             what reaches it is not.",
        ),
        (Hook::Output, FILTER, Policy::Accept),
        sent,
    ));
    table.chains.extend(redirection);
    table.chains.extend(translation(config));
    Ok(Ruleset {
        tables: vec![table],
    })
}

/// The table atomos's ruleset is, of the `inet` family.
pub(super) const TABLE: &str = "atomos";

/// nftables' priority `raw`, before the connection tracker.
const RAW: i32 = -300;

/// nftables' priority `mangle`.
const MANGLE: i32 = -150;

/// nftables' priority `filter`.
const FILTER: i32 = 0;

/// A base chain of the type `filter` named `name`, its `comment` at its
/// top, hung at `hook` and `priority` with `policy`, of `rules`.
fn chain(
    name: &str,
    comment: Option<&str>,
    (hook, priority, policy): (Hook, i32, Policy),
    rules: Vec<Rule>,
) -> Chain {
    Chain {
        name: name.to_owned(),
        line: 0,
        comment: comment.map(str::to_owned),
        base: Some(Base {
            kind: ChainKind::Filter,
            hook,
            priority,
            policy,
        }),
        rules,
    }
}

/// `rules`, the first of them said to be for what `heading` says -- above
/// what the first says itself where it says something.
fn headed(mut rules: Vec<Rule>, heading: &str) -> Vec<Rule> {
    if let Some(first) = rules.first_mut() {
        first.heading = Some(match first.heading.take() {
            Some(own) => format!("{heading}\n{own}"),
            None => heading.to_owned(),
        });
    }
    rules
}

/// The input chain: what is screened before anything is counted, the
/// guards, the state checks, the machine talking to itself, the check of
/// the address a packet is for, IPv6's neighbours, the answers to the scan
/// service's browse, and the openings.
fn input(config: &Config, openings: &[Opening], answers: Vec<Rule>) -> Result<Vec<Rule>, Error> {
    let mut rules = screened(config);
    rules.extend(guards(config, openings));
    rules.push(
        Rule::of(vec![
            make::state(&[states::ESTABLISHED, states::RELATED]),
            ACCEPT,
        ])
        .headed(
            "A reply to something this machine asked for. nftables has to be\n\
             told this; systems that do it invisibly are systems where nobody\n\
             knows it is happening.",
        ),
    );
    rules.push(
        Rule::of(vec![make::state(&[states::INVALID]), DROP])
            .headed("A packet that belongs to no conversation and says it does."),
    );
    rules.push(
        Rule::of(vec![
            make::names(Field::InputInterface, &[LOOPBACK]),
            ACCEPT,
        ])
        .headed(
            "The machine talking to itself, which is most of what a service does\n\
             -- and the handshake the SYN proxy has checked, handed on to the\n\
             service as the machine's own. The loopback's addresses from anywhere\n\
             else were dropped before (early).",
        ),
    );
    rules.extend(headed(
        arrival(config)?,
        "A packet for an address this machine does not have on the interface\n\
         it came in on. Linux answers for all its addresses on every\n\
         interface, so without this a guest could reach the resolver on the\n\
         private network's address through the guests' interface -- past every\n\
         opening below, which is written by interface. Broadcast stays, because\n\
         that is how a client without an address asks for one.",
    ));
    rules.extend(neighbours(config)?);
    rules.extend(answers);
    rules.extend(headed(
        written(config, openings)?,
        "Nothing else. No ICMP from outside but an echo on a network this\n\
         machine serves, and what an existing conversation needs is already\n\
         covered above.",
    ));
    rules.push(dropped_logged("input"));
    Ok(rules)
}

/// What the chain `hook` drops by its policy, logged before it is, ten a
/// second at most (M5.124, Q-561): the last rule of the chain, which every
/// packet that reaches it passes on to the drop, so that an administrator
/// sees why one went missing without capturing it.
fn dropped_logged(hook: &str) -> Rule {
    Rule::of(vec![
        make::limit(Rate::within(10, Per::Second).burst(20)),
        make::log(format!("atomos-dropped {hook}: ")),
    ])
    .headed(
        "What the policy drops, logged before it is, ten a second at most, so\n\
         that nobody has to capture a packet to see why it went missing.",
    )
}

/// The forward chain: what the tunnels carry, the limits, the state
/// checks, what no router forwards, the threat feeds, the ceilings, what
/// the routes withhold of what they carry, the routes, and what a network
/// without a route to the internet sends there (`egress`).
fn forward(config: &Config, egress: egress::Egress) -> Result<Vec<Rule>, Error> {
    let mut rules = tunnels::carried(config, &[])?;
    rules.extend(limits(config));
    rules.push(Rule::of(vec![
        make::state(&[states::ESTABLISHED, states::RELATED]),
        ACCEPT,
    ]));
    rules.push(Rule::of(vec![make::state(&[states::INVALID]), DROP]));
    rules.extend(egress.unforwarded);
    rules.extend(blocked(config));
    rules.extend(ceilings(config));
    let mut routed = egress.withheld;
    routed.extend(forwarding(config)?);
    rules.extend(headed(
        routed,
        "Between networks, nothing -- until a route in the configuration\n\
         says otherwise, and then only that route.",
    ));
    rules.extend(egress.unrouted);
    rules.push(dropped_logged("forward"));
    Ok(rules)
}

/// The loopback's name.
const LOOPBACK: &str = "lo";

/// `written`, an IPv4 address, prefix or range the configuration gives, as
/// its interval.
///
/// # Errors
///
/// [`Error::Unsupported`]: it is none, which the configuration's
/// validation refuses before.
fn ipv4(written: &str) -> Result<Interval, Error> {
    make::ipv4(written).ok_or_else(|| Error::Unsupported {
        module: ID,
        problem: format!("{written} is no IPv4 address, prefix or range the ruleset can hold"),
    })
}

/// Each of `written` as [`ipv4`] reads it.
fn ipv4s(written: &[impl AsRef<str>]) -> Result<Vec<Interval>, Error> {
    written.iter().map(|one| ipv4(one.as_ref())).collect()
}

/// `written`, an IPv6 address, prefix or range, as its interval.
///
/// # Errors
///
/// [`Error::Unsupported`]: it is none.
fn ipv6_interval(written: &str) -> Result<Interval, Error> {
    make::ipv6(written).ok_or_else(|| Error::Unsupported {
        module: ID,
        problem: format!("{written} is no IPv6 address, prefix or range the ruleset can hold"),
    })
}

/// Each of `written` as [`ipv6_interval`] reads it.
fn ipv6_intervals(written: &[impl AsRef<str>]) -> Result<Vec<Interval>, Error> {
    written
        .iter()
        .map(|one| ipv6_interval(one.as_ref()))
        .collect()
}

/// The field of `protocol`'s destination port.
fn destination_port(protocol: Protocol) -> Field {
    match protocol {
        Protocol::Tcp => Field::TcpDestinationPort,
        Protocol::Udp => Field::UdpDestinationPort,
    }
}

/// `icmp type echo-request`.
fn echo_request() -> Term {
    make::is(Field::IcmpType, &[Interval::of(ECHO_REQUEST)])
}

/// ICMP's echo request, by its number.
const ECHO_REQUEST: u128 = 8;

/// ICMP's echo reply, by its number.
const ECHO_REPLY: u128 = 0;

/// `fib daddr . iif type local`: for an address of this machine's on the
/// interface the packet came in on.
fn local_here() -> Term {
    Term::Match(Match::Destination {
        per_interface: true,
        negated: false,
        kinds: vec![AddressKind::Local],
    })
}

/// `fib daddr type local`: for an address of this machine's on any of its
/// interfaces.
fn local_anywhere() -> Term {
    Term::Match(Match::Destination {
        per_interface: false,
        negated: false,
        kinds: vec![AddressKind::Local],
    })
}

/// The sets the ceilings count in: each client's forwarded connections, and
/// its new ones a second -- everyone's, and each network's that says its own.
fn ceiling_sets(config: &Config) -> Vec<Set> {
    let mut out = Vec::new();
    let mut set = |name: &str, counted: &str, expiry: Option<Expiry>| {
        let mut set = Set::new(name, Key::Ipv4).commented(counted);
        set.size = Some(HELD);
        set = match expiry {
            Some(expiry) => expiry.on(set),
            None => Set {
                dynamic: true,
                ..set
            },
        };
        out.push(set);
    };
    set(
        "atomos_concurrent",
        "Each client's forwarded connections, counted (Q-156).",
        None,
    );
    set(
        "atomos_new",
        "Each client's new forwarded connections, a second.",
        Some(NEW_KEPT),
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
                None,
            );
        }
        if connections.value.new.is_some() {
            set(
                &network_new_set(name),
                &format!("Each client of {name}: its new forwarded connections, a second."),
                Some(NEW_KEPT),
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
        let mut attempts = Set::new(peer_attempts_set(name), Key::Ipv4).commented(format!(
            "Each client of {name} that sent another what nothing lets through."
        ));
        attempts.size = Some(HELD);
        out.push(IDLE.on(attempts));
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
fn ceilings(config: &Config) -> Vec<Rule> {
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
    let on = |network: &Network| {
        make::names(Field::InputInterface, &interface_names(config, &[network]))
    };
    let new = || make::state(&[states::NEW]);
    let mut out = Vec::new();
    for (network, n) in &concurrent {
        let name = &network.name.value;
        out.push(
            Rule::of(vec![
                new(),
                on(network),
                make::add(
                    network_concurrent_set(name),
                    Field::Ipv4Source,
                    Some(Meter::CountOver(*n)),
                ),
                COUNTER,
                DROP,
            ])
            .headed(format!(
                "Each client of {name}: {n} forwarded connections at once."
            )),
        );
    }
    for (network, n) in &per_second {
        let name = &network.name.value;
        out.push(
            Rule::of(vec![
                new(),
                on(network),
                make::add(
                    network_new_set(name),
                    Field::Ipv4Source,
                    Some(Meter::Rate(
                        Rate::over((*n).into(), Per::Second).burst(Connections::at_once(*n)),
                    )),
                ),
                COUNTER,
                DROP,
            ])
            .headed(format!(
                "Each client of {name}: {n} new forwarded connections a second."
            )),
        );
    }
    // Everyone's ceiling holds nobody a network gives its own.
    let except = |own: &[(&Network, u32)]| -> Vec<Term> {
        if own.is_empty() {
            return Vec::new();
        }
        let networks: Vec<&Network> = own.iter().map(|(network, _)| *network).collect();
        vec![make::not_names(
            Field::InputInterface,
            &interface_names(config, &networks),
        )]
    };
    let who = if concurrent.is_empty() && per_second.is_empty() {
        "Every client"
    } else {
        "Every client no network gives its own"
    };
    let mut everyone = vec![new()];
    everyone.extend(except(&concurrent));
    everyone.extend([
        make::add(
            "atomos_concurrent",
            Field::Ipv4Source,
            Some(Meter::CountOver(CONCURRENT)),
        ),
        COUNTER,
        DROP,
    ]);
    out.push(Rule::of(everyone).headed(format!(
        "{who}: {CONCURRENT} forwarded connections at once, a sixteenth of the\n\
         connection table, and {PER_SECOND} new ones a second, {AT_ONCE} at once."
    )));
    let mut new_ones = vec![new()];
    new_ones.extend(except(&per_second));
    new_ones.extend([
        make::add(
            "atomos_new",
            Field::Ipv4Source,
            Some(Meter::Rate(
                Rate::over(PER_SECOND.into(), Per::Second).burst(AT_ONCE),
            )),
        ),
        COUNTER,
        DROP,
    ]);
    out.push(Rule::of(new_ones));
    out
}

/// The interfaces `networks` are on this machine, each once in the order
/// the networks name them.
fn interface_names(config: &Config, networks: &[&Network]) -> Vec<String> {
    let mut named: Vec<String> = Vec::new();
    for network in networks {
        for device in config.interfaces(&network.name.value) {
            once(&mut named, device.name);
        }
    }
    named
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

    /// `atomos-firewall`, the packet filter's owner, which its unit runs
    /// as its own account; and `atomos-connection-table`, root's alone to
    /// run, as its unit runs it as root.
    fn programs(&self) -> &'static [Runs] {
        &[
            Runs {
                program: &atomos_programs::FIREWALL,
                mode: 0o755,
            },
            Runs {
                program: &atomos_programs::CONNECTION_TABLE,
                mode: 0o700,
            },
        ]
    }

    /// The owner on every machine: there is no machine without a
    /// firewall. The connection table's program on a machine that carries
    /// other machines' connections, whose table it sizes by its memory at
    /// every start (measurement 0097).
    fn runs(&self, config: &Config, program: &atomos_programs::Program) -> bool {
        program.name == atomos_programs::FIREWALL.name
            || filtering::connection_share(config).is_some()
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

/// Which of the module's steps a step is: the input each carries, and
/// its values -- nftables' tools, the owner's unit and the connection
/// table, and the ruleset.
const PART: &str = "part";

/// The step that installs nftables' tools ([`PART`]).
const TOOLS: &str = "tools";

/// The step that lays what loads the ruleset and holds it ([`PART`]).
const HOLDER: &str = "holder";

/// The step that writes the ruleset ([`PART`]).
const RULES_PART: &str = "ruleset";

/// What a ruleset step carries the declaration in: the file's JSON, which
/// is all it writes.
const DECLARATION: &str = "declaration";

impl Legacy for Firewall {
    /// Asked alone, a command of its own: the claims derived of a copy of
    /// `config`, and no proof made before.
    fn steps(&self, config: &Config, generated: &Generated) -> Result<Vec<Step>, Error> {
        let claimed = Claimed::new(config.clone());
        self.steps_asked(&Asking::new(&claimed, &Kept::new()), generated)
    }

    /// The claims of who reaches what read from the configuration's one
    /// derivation of its claims, and the ruleset's proof kept for the
    /// command ([`Asking`]).
    fn steps_asked(&self, asking: &Asking<'_>, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let config: &Config = asking.claimed();
        // Steps always, whatever the configuration says. There is no field
        // here and no way to ask for no firewall: a machine without one is
        // not a machine this project builds. Nor is it declared anywhere: the
        // ruleset is made of the routes, the services and the networks
        // together, and no one line asked for it.
        let openings = openings(config);
        let crossings = config.firewall.routes.len();
        let summary = match (openings.len(), crossings) {
            (0, 0) => "Configure firewall: deny everything".to_owned(),
            (open, 0) => format!(
                "Configure firewall: deny by default, {}",
                counted(open, "opening")
            ),
            (open, across) => format!(
                "Configure firewall: deny by default, {}, {}",
                counted(open, "opening"),
                counted(across, "forwarding route")
            ),
        };
        let tools = apt::installing(
            Step::new(
                ID,
                "Install nftables, whose tools read the kernel's ruleset",
                crate::limits::INSTALLS,
            ),
            [PACKAGE],
        )
        .with(PART, TOOLS);
        // What brings the networks up, which waits for the firewall, on a
        // machine that has a network at all: NetworkManager, or the atomos
        // Network Manager where it owns the links (decision 0338).
        let network = if config.networks.is_empty() {
            NO_NETWORK
        } else {
            match Subsystem::of(config) {
                Subsystem::NetworkManager => networkmanager::UNIT,
                Subsystem::AtomosNetworkManager => NETWORK_MANAGER_UNIT,
            }
        };
        let holder = systemd::Failed::carried(
            Step::new(
                ID,
                "Lay what loads the ruleset at boot and holds it",
                crate::limits::WRITES,
            ),
            config,
        )
        .with(PART, HOLDER)
        .with(
            "connections",
            filtering::connection_share(config)
                .map_or_else(|| table::FIXED.to_owned(), |share| share.to_string()),
        )
        .with("network", network);
        // What it writes, and nothing else: it runs no program (Q-106).
        let holder = table::written(filtering::connection_share(config).is_some())
            .into_iter()
            .chain(unit::written())
            .chain((network != NO_NETWORK).then(|| {
                Place::path(format!(
                    "{}/{network}.d/{}.conf",
                    systemd::DIRECTORY,
                    atomos_config::expectations::BACKEND_AFTER_RULESET
                ))
            }))
            .fold(holder, Step::writes);
        let told = tracking(config);
        let holder = told.iter().fold(
            holder.with(
                "tracking",
                told.iter()
                    .map(|(key, _)| *key)
                    .collect::<Vec<_>>()
                    .join(" "),
            ),
            |step, (key, value)| step.with(format!("{TRACKING}{key}"), value.as_str()),
        );
        // The ruleset: a file the owner reads, and nothing else -- no package,
        // no program run, so that it stands after every step that runs one
        // (decision 0022) and its change rebuilds nothing but itself.
        let value = ruleset(config)?;
        let written = Written::of(value.clone());
        let mut rules = Step::new(ID, summary, crate::limits::WRITES)
            .reads_nothing()
            .writes(Place::path(PLACE))
            .with(PART, RULES_PART)
            .with(DECLARATION, written.json());
        // The proof before the version (roadmap M21.24, decision 0309): the
        // ruleset this step writes, the value the owner loads, held to the
        // plan's isolation and the administrators' way in, before a plan with
        // it exists -- so that validating refuses what building would. And
        // who reaches what (the owner, 2026-12-24, D-20261224-1434-19): each
        // claim the image makes of a conversation from a network to it or
        // across it, answered by the same evaluation -- one it answers
        // otherwise is refused with the rule that decides -- and the answers
        // kept with the step for whoever shows them.
        rules.answered = proof::proved(asking, &value)?
            .iter()
            .map(Reach::answered)
            .collect();
        Ok(vec![tools, holder, rules])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        match step.inputs.get(PART).map(String::as_str) {
            Some(TOOLS) => apt::install(build, &Request::of([PACKAGE])?),
            Some(HOLDER) => held(step, build),
            Some(RULES_PART) => {
                let declaration =
                    step.inputs
                        .get(DECLARATION)
                        .ok_or_else(|| Error::Unsupported {
                            module: ID,
                            problem: "a ruleset step without its declaration -- not even one that \
                                  opens nothing"
                                .to_owned(),
                        })?;
                // JSON has no comments: the file is the value alone.
                systemfile::install_value(
                    build.image,
                    &SystemFile {
                        path: PLACE.to_owned(),
                        contents: declaration.clone(),
                        because: "§12: the firewall is always on".to_owned(),
                    },
                )
            }
            other => Err(Error::Unsupported {
                module: ID,
                problem: format!(
                    "a step of the firewall's that is none of its parts: {}",
                    other.unwrap_or("none said")
                ),
            }),
        }
    }
}

/// What loads the ruleset at boot and holds it, and the connection table it
/// counts on: the holder step's work ([`HOLDER`]).
fn held(step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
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
        })?
        .split_whitespace()
        .map(|key| {
            step.inputs
                .get(&format!("{TRACKING}{key}"))
                .map(|value| (key, value.as_str()))
                .ok_or_else(|| Error::Unsupported {
                    module: ID,
                    problem: format!(
                        "a step that tells the connection tracker {key}, and not what"
                    ),
                })
        })
        .collect::<Result<Vec<_>, _>>()?;
    table::sized(build, connections, &tracking)?;

    // The owner, which loads the ruleset at every start and holds its
    // table: its unit in the network's layer (decision 0152), a check of
    // the boot's assessment -- a version whose ruleset does not load is one
    // with nothing in front of it (Q-383) -- and kept on while the machine
    // runs (decision 0086 as amended 2026-12-24).
    unit::laid(build, systemd::Failed::declared(step)?)?;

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

/// `network`, the unit that brings the networks up, waiting for the
/// ruleset, and not coming up without it.
fn held_back_by_the_ruleset(build: &mut Build<'_>, network: &str) -> Result<(), Error> {
    systemd::change(
        build.image,
        &Changed {
            unit: network,
            layer: None,
            name: atomos_config::expectations::BACKEND_AFTER_RULESET,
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
            stop: &[],
            reloaded: &[],
            reload_cleared: false,
            logs: None,
        },
    )
}

/// The ruleset a ruleset step of the module's carries ([`DECLARATION`]):
/// what the owner loads, and what the proof and who reaches what read.
///
/// # Errors
///
/// [`Error::Unsupported`]: the step carries none, or one that is not of
/// the form.
#[cfg(test)]
pub(super) fn carried(step: &Step) -> Result<Ruleset, Error> {
    let declaration = step
        .inputs
        .get(DECLARATION)
        .ok_or_else(|| Error::Unsupported {
            module: ID,
            problem: "a step of the firewall's that carries no ruleset".to_owned(),
        })?;
    atomos_firewall_interface::file::read(declaration.as_bytes())
        .map(|written| written.ruleset)
        .map_err(|error| Error::Unsupported {
            module: ID,
            problem: format!(
                "the ruleset a step carries is not of its form: {}",
                atomos_error::said(&error)
            ),
        })
}

/// The ruleset step of `steps`, the module's.
#[cfg(test)]
fn ruleset_step(steps: Vec<Step>) -> Step {
    steps
        .into_iter()
        .find(|step| step.inputs.get(PART).map(String::as_str) == Some(RULES_PART))
        .expect("the module makes a ruleset step")
}

/// The ruleset `step` carries, as a person is shown it: each part at the
/// line it is laid out at.
#[cfg(test)]
fn step_text(step: &Step) -> String {
    let mut ruleset = carried(step).expect("the step carries its ruleset");
    ruleset.lay_out();
    ruleset.to_string()
}

/// What the inputs of the step name the value of a parameter the
/// connection tracker is told by, before its key ([`tracking`]): each key
/// the step's `tracking` input lists, apart by spaces -- none where the
/// tracker is told nothing, and the input there all the same, so that a
/// step that does not say is told from one that says nothing.
const TRACKING: &str = "tracking:";

/// What the connection tracker is told beside its table's size, each
/// parameter and its value ([`TRACKING`] in the step): where the SYN proxy
/// answers, what it needs -- no connection taken up in its middle
/// (`nf_conntrack_tcp_loose`), or the client's answer to the proxy's cookie
/// would be taken for one rather than handed to the proxy as the stranger
/// it is; timestamps, which carry the options the
/// cookie encodes; and the receive buffers the window scale it announces is
/// derived from ([`WINDOW_SCALE`]). Elsewhere the kernel's own: a connection
/// forgotten there is taken up again by its next packet. How long an idle
/// connection is remembered is the kernel's five days everywhere, but for
/// what this machine translates ([`TRANSLATED`]). And where the machine
/// dials a PPPoE session, each connection's packets and bytes counted and
/// its start stamped ([`filtering::accounted`]).
fn tracking(config: &Config) -> Vec<(&'static str, String)> {
    let mut told = Vec::new();
    if !filtering::proxied(config).is_empty() {
        let [least, first, most] = filtering::RECEIVE_BUFFER;
        told.extend([
            ("net.netfilter.nf_conntrack_tcp_loose", "0".to_owned()),
            ("net.ipv4.tcp_timestamps", "1".to_owned()),
            ("net.ipv4.tcp_rmem", format!("{least} {first} {most}")),
            (
                "net.core.rmem_max",
                filtering::RECEIVE_BUFFER_ASKED.to_string(),
            ),
        ]);
    }
    // The Network Manager learns when the line is quiet from what the
    // tracker's entries carried, and renews the session then (roadmap
    // M21.33): the kernel counts and stamps only an entry made once these
    // are set, so the image sets them before anything is connected.
    if filtering::accounted(config) {
        told.extend(
            filtering::ACCOUNTED
                .iter()
                .map(|setting| (*setting, "1".to_owned())),
        );
    }
    told
}

/// TCP's flags as a rule masks them, each its bit.
mod flags {
    /// `fin`.
    pub(super) const FIN: u8 = 1;
    /// `syn`.
    pub(super) const SYN: u8 = 2;
    /// `rst`.
    pub(super) const RST: u8 = 4;
    /// `psh`.
    pub(super) const PSH: u8 = 8;
    /// `ack`.
    pub(super) const ACK: u8 = 16;
    /// `urg`.
    pub(super) const URG: u8 = 32;
}

/// The TCP flag combinations no stack sends, each a mask and what under it
/// gives the packet away: no flag at all, a handshake that also ends or
/// resets, an end that also resets, and an end, a push or urgent data
/// without the acknowledgement every segment after the first carries
/// (RFC 9293, 3.10.7.4). The scans of nmap's `-sN`, `-sF` and `-sX` among
/// them; conntrack calls each invalid too, but only once it has looked it
/// up, and a packet the SYN proxy keeps from it is never looked up.
const NO_STACK_SENDS: &[(u8, u8)] = {
    use flags::{ACK, FIN, PSH, RST, SYN, URG};
    &[
        (FIN | SYN | RST | PSH | ACK | URG, 0),
        (FIN | SYN, FIN | SYN),
        (SYN | RST, SYN | RST),
        (FIN | RST, FIN | RST),
        (FIN | ACK, FIN),
        (PSH | ACK, PSH),
        (URG | ACK, URG),
    ]
};

/// What a SYN is, exactly, under the flags that decide a handshake: neither
/// an end, a reset nor an acknowledgement -- ECN's two flags beside it left
/// as they are, which a client that offers ECN sets.
fn only_syn() -> Term {
    use flags::{ACK, FIN, RST, SYN};
    make::flags(FIN | SYN | RST | ACK, SYN, false)
}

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
    /// `set`, its elements expiring so: dynamic, its timeout, and how often
    /// the kernel collects what expired -- a tenth of the timeout. The
    /// kernel's own interval is a second for every set, whatever its
    /// timeout: a router with two dozen of them woke for them two dozen
    /// times a second, idle, and an emulated one aged at a fifth of its
    /// pace (the long run at ea0d39c0). Collected less often, an expired
    /// element holds its place a tenth of the timeout longer at most,
    /// which a set filled by live senders -- the flood it is there for --
    /// does not notice: it refuses as it did.
    fn on(self, set: Set) -> Set {
        Set {
            dynamic: true,
            timeout: Some(self.0.saturating_mul(1_000)),
            sweep: Some((self.0 / 10).max(1).saturating_mul(1_000)),
            ..set
        }
    }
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

/// Sources no packet has but on the loopback, dropped and counted; and the
/// unspecified one, over IPv4 and, where IPv6 is taken, over IPv6, but to
/// what a client without an address asks.
fn martians(config: &Config) -> Result<Vec<Rule>, Error> {
    let mut rules = Vec::new();
    let martians: Vec<String> = filtering::MARTIANS
        .iter()
        .map(ToString::to_string)
        .collect();
    rules.push(
        Rule::of(vec![
            make::is(Field::Ipv4Source, &ipv4s(&martians)?),
            COUNTER,
            DROP,
        ])
        .headed(
            "Sources no packet has but on the loopback; and the unspecified\n\
             one, but from a client without an address that asks for one.",
        ),
    );
    rules.push(Rule::of(vec![
        make::is(Field::Ipv4Source, &[ipv4("0.0.0.0/8")?]),
        make::is_not(
            Field::Ipv4Destination,
            &ipv4s(filtering::UNSPECIFIED_SOURCE_TO)?,
        ),
        COUNTER,
        DROP,
    ]));
    if ipv6::taken_anywhere(config) {
        rules.push(
            Rule::of(vec![
                make::is(Field::Ipv6Source, &[ipv6_interval("::")?]),
                make::is_not(
                    Field::Ipv6Destination,
                    &[ipv6_interval(ipv6::UNSPECIFIED_SOURCE_TO)?],
                ),
                COUNTER,
                DROP,
            ])
            .headed(
                "Over IPv6 the unspecified source, but from a neighbour that asks\n\
                 whether an address is taken, or reports its groups, on the link\n\
                 (RFC 4861 7.1.1, RFC 3810 5.2.13). The loopback's address and\n\
                 multicast from a wire the kernel drops as it takes them in.",
            ),
        );
    }
    Ok(rules)
}

/// The early chain, before the connection tracker: sources no packet has,
/// TCP flags no stack sends, reverse-path filtering -- by the table of the
/// way out a packet arrived by, where there are several -- the first half
/// of the SYN proxy, where a SYN to a port it answers above the port's
/// threshold is kept from the tracker, which would otherwise make an entry
/// for every one of a flood; and `WireGuard`'s ports on a network the
/// internet reaches into, kept from it as well.
fn early(config: &Config, openings: &[Opening]) -> Result<Vec<Rule>, Error> {
    let mut out = vec![
        Rule::of(vec![
            make::names(Field::InputInterface, &[LOOPBACK]),
            ACCEPT,
        ])
        .headed("The machine talking to itself."),
    ];
    out.extend(martians(config)?);
    out.extend(headed(
        NO_STACK_SENDS
            .iter()
            .map(|(mask, value)| Rule::of(vec![make::flags(*mask, *value, false), COUNTER, DROP]))
            .collect(),
        "TCP flags no stack sends.",
    ));
    out.extend(reverse_paths(config));
    out.extend(narrowed(openings));
    out.extend(headed(
        filtering::proxied(config)
            .into_iter()
            .map(|opening| {
                Rule::of(vec![
                    make::names(Field::InputInterface, &[opening.network.as_str()]),
                    make::family(families::IPV4),
                    make::port(Field::TcpDestinationPort, opening.port),
                    only_syn(),
                    local_here(),
                    make::named_limit(opening.limit),
                    NOTRACK,
                ])
            })
            .collect(),
        &format!(
            "A SYN, to a port the SYN proxy answers, from a network the internet\n\
             reaches into, once they come faster than the port's threshold: kept\n\
             from the tracker until its sender has answered the proxy's cookie.\n\
             Below it, a SYN is tracked as any other, with every option its\n\
             client offered. Each port's threshold is a named limit, which\n\
             atomos-firewall sizes to the connection table in force as it loads\n\
             the ruleset, so that a flood below every threshold holds at most a\n\
             {}th of the table, for {} s each entry. Only a SYN for an address\n\
             of the network it came in on: one for another is tracked, and\n\
             dropped as it arrives, flood or not.",
            rules::FLOOD_SHARE,
            rules::HANDSHAKE_SECONDS
        ),
    ));
    out.extend(headed(
        filtering::untracked(config)
            .into_iter()
            .map(|port| {
                Rule::of(vec![
                    make::names(Field::InputInterface, &[port.network.as_str()]),
                    make::port(Field::UdpDestinationPort, port.port),
                    local_here(),
                    NOTRACK,
                ])
                .commented(port.because)
            })
            .collect(),
        "WireGuard, on a network the internet reaches into: kept from the\n\
         tracker, so that a forged datagram is no entry of its table.\n\
         WireGuard limits each sender's handshakes itself.",
    ));
    Ok(out)
}

/// The early chain's reverse-path filtering: strict on every interface but
/// a tunnel, whose peers are routed asymmetrically by nature, and loose
/// there -- and, where there are several ways out, what arrives by one is
/// asked of that one's table, by the mark its rules ask it by, and the mark
/// taken off again (Q-272): the lookup of a sender on the internet finds
/// the way out the packet came by, not only the first, whose default
/// `main`'s would be.
fn reverse_paths(config: &Config) -> Vec<Rule> {
    let mut out = Vec::new();
    let places = places(config);
    if !places.is_empty() {
        let ways: Vec<&str> = places.iter().map(|(name, _)| *name).collect();
        out.push(
            Rule::of(vec![
                make::names(Field::InputInterface, &ways),
                Term::Statement(Statement::MarkByInterface(
                    places
                        .iter()
                        .map(|(name, table)| ((*name).to_owned(), *table))
                        .collect(),
                )),
            ])
            .headed(
                "Several ways out: what arrives by one is marked as its own, for\n\
                 the check below to ask its table.",
            ),
        );
    }
    let tunnels = config.tunnels();
    let mut strict: Vec<Term> = Vec::new();
    if !tunnels.is_empty() {
        strict.push(make::not_names(Field::InputInterface, &tunnels));
    }
    // A member of a cluster: a pod's frame bridged to another pod on this
    // machine is shown with the pod's own interface (`br_netfilter`), which
    // no route leads back through (docs/modules/firewall.md, bridged
    // frames). There the source is held to this member's own pods'
    // addresses instead -- never the whole pods' range, which would let a
    // pod send as another member's pod (the security review of 2026-12-21).
    // What a pod sends up through the bridge is held by the strict check
    // below: another member's subnet routes by the pods' tunnel.
    if config.cluster.is_some() {
        let pods = format!("{PODS_PREFIX}*");
        out.push(
            Rule::of(vec![
                make::names(Field::InputInterface, &[pods.as_str()]),
                make::not_member(Field::Ipv4Source, PODS_OWN),
                COUNTER,
                DROP,
            ])
            .headed(
                "A pod's own interface, which a frame bridged from it to another pod\n\
                 arrives by: no route leads back through it, so its source is held\n\
                 to this member's own pods' addresses rather than to the routes --\n\
                 not another member's pods', nor any other (decision 0148).",
            ),
        );
        strict.push(make::not_names(Field::InputInterface, &[pods.as_str()]));
    }
    let checked = |strict: bool| Term::Match(Match::ReversePathMissing { strict });
    let mut ipv4_strict = strict;
    ipv4_strict.extend([make::family(families::IPV4), checked(true), COUNTER, DROP]);
    out.push(Rule::of(ipv4_strict).headed(
        "A source this machine would not answer through the interface the\n\
         packet came in on: strict reverse-path filtering. The unspecified\n\
         source, a client asking for an address, the kernel's lookup lets\n\
         through itself.",
    ));
    if ipv6::taken_anywhere(config) {
        out.push(
            Rule::of(vec![
                make::family(families::IPV6),
                checked(true),
                COUNTER,
                DROP,
            ])
            .headed(
                "And over IPv6, strict wherever it is on, as no tunnel carries it;\n\
                 the unspecified source of a neighbour's duplicate address\n\
                 detection the kernel's lookup lets through itself.",
            ),
        );
    }
    if !tunnels.is_empty() {
        out.push(
            Rule::of(vec![
                make::names(Field::InputInterface, &tunnels),
                make::family(families::IPV4),
                checked(false),
                COUNTER,
                DROP,
            ])
            .headed(
                "A tunnel's peers are routed asymmetrically by its nature: there, a\n\
                 source no route at all leads to.",
            ),
        );
    }
    if !places.is_empty() {
        out.push(Rule::of(vec![make::mark(0)]));
    }
    out
}

/// The chain before the kernel reassembles fragments, where any are dropped:
/// a fragment addressed to this machine on a network where nothing it runs
/// or translates needs one ([`filtering::unfragmented`]), before reassembly
/// holds it in memory for half a minute waiting for the rest: over IPv6
/// too, where a link may take it ([`ipv6::taken_anywhere`]) -- on a link
/// outside the set of [`boundary::ipv6_boundary`], which comes before, it
/// is dropped already. None on a machine where every network may need one.
fn fragments(config: &Config) -> Option<Chain> {
    let unfragmented = filtering::unfragmented(config);
    if unfragmented.is_empty() {
        return None;
    }
    let on = || make::names(Field::InputInterface, &unfragmented);
    let mut rules = vec![Rule::of(vec![
        on(),
        FRAGMENT,
        local_anywhere(),
        COUNTER,
        DROP,
    ])];
    let families = if ipv6::taken_anywhere(config) {
        rules.push(Rule::of(vec![
            on(),
            IPV6_FRAGMENT,
            local_anywhere(),
            COUNTER,
            DROP,
        ]));
        "over either family -- over IPv6 one\nwith a fragment header."
    } else {
        "over IPv4."
    };
    Some(chain(
        "fragments",
        Some(&format!(
            "Before the kernel reassembles fragments, which it does at -400:\n\
             one addressed to this machine on a network where nothing it runs\n\
             or translates needs one, {families}"
        )),
        (Hook::Prerouting, BEFORE_REASSEMBLY, Policy::Accept),
        rules,
    ))
}

/// Where the chain of [`fragments`] hangs: before the kernel reassembles
/// fragments, at -400.
const BEFORE_REASSEMBLY: i32 = -450;

/// The chain before the connection tracker of what this machine sends: the
/// answers of a `WireGuard` port the early chain keeps from the tracker,
/// and the SYN proxy's own answer ([`proxy_syn_ack`]) on every port it
/// answers. None where there is neither.
fn early_output(config: &Config) -> Option<Chain> {
    let untracked = filtering::untracked(config);
    let mut ports: Vec<u16> = filtering::proxied(config)
        .iter()
        .map(|opening| opening.port)
        .collect();
    ports.sort_unstable();
    ports.dedup();
    if untracked.is_empty() && ports.is_empty() {
        return None;
    }
    let mut rules: Vec<Rule> = untracked
        .into_iter()
        .map(|port| {
            Rule::of(vec![
                make::names(Field::OutputInterface, &[port.network.as_str()]),
                make::port(Field::UdpSourcePort, port.port),
                NOTRACK,
            ])
            .commented(port.because)
        })
        .collect();
    rules.extend(headed(
        ports
            .into_iter()
            .map(|port| {
                let mut terms = vec![
                    make::family(families::IPV4),
                    make::port(Field::TcpSourcePort, port),
                ];
                terms.extend(proxy_syn_ack());
                terms.extend([NOTRACK, Term::Statement(Statement::Window(PROXIED_WINDOW))]);
                Rule::of(terms)
            })
            .collect(),
        "The SYN proxy's own answer, a SYN-ACK without a window, which\n\
         no listener sends: kept from the tracker as the SYN it answers\n\
         was. Tracked, it meets the entry a client's earlier connection\n\
         from the same port left, closed and still remembered, which\n\
         shifts its sequence number and timestamp by that connection's\n\
         offsets: the cookie the client answers is no longer the\n\
         proxy's, and the client is never handed on (measurement 0354).\n\
         Then given a window of one byte, which the match has read as\n\
         none before: a client that speaks first and lost its\n\
         handshake ACK, or whose SYN the proxy sends the server was\n\
         lost, has room to send a byte, which carries its cookie as\n\
         the proxy checks it, and is handed on; at none it probes one\n\
         below and hangs for good (measurement 0354, section 6).",
    ));
    Some(chain(
        "early_output",
        Some("What this machine sends, before the connection tracker looks at it."),
        (Hook::Output, RAW, Policy::Accept),
        rules,
    ))
}

/// What the SYN proxy's answer to a SYN is, exactly, as the kernel sends it:
/// a SYN-ACK whose window is none (`synproxy_send_client_synack` announces
/// none until the server's connection exists), which no listener's is. The
/// rule that reads it gives it [`PROXIED_WINDOW`] after.
fn proxy_syn_ack() -> [Term; 2] {
    use flags::{ACK, FIN, RST, SYN};
    [
        make::flags(FIN | SYN | RST | ACK, SYN | ACK, false),
        make::is(Field::TcpWindow, &[Interval::of(0)]),
    ]
}

/// The chain that routes what this machine sends from its address on one
/// of several ways out by that one (Q-272): an answer leaves by the way out
/// its question arrived by, whichever is first -- the SYN proxy's, the
/// kernel's own and an untracked one alike, as all carry the address.
/// Marked with the way out's table, which its rules then ask, and routed
/// again. None with one way out, whose routes are `main`'s.
fn ways_out(config: &Config) -> Option<Chain> {
    let places = places(config);
    if places.is_empty() {
        return None;
    }
    let rules = places
        .into_iter()
        .map(|(name, table)| {
            Rule::of(vec![
                make::member(Field::Ipv4Source, format!("{OWN}.{name}")),
                make::mark(table),
            ])
        })
        .collect();
    let mut chain = chain(
        "ways_out",
        Some(
            "What this machine sends from its address on one of its ways out\n\
             leaves by that one: an answer by the way its question came.",
        ),
        (Hook::Output, MANGLE, Policy::Accept),
        rules,
    );
    if let Some(base) = &mut chain.base {
        base.kind = ChainKind::Route;
    }
    Some(chain)
}

/// What the input chain does before it counts anything: where there are
/// several ways out, this machine's address on each learnt from what
/// arrives asking for it ([`ways_out`]); on each network the internet
/// reaches into, a new conversation from a bogon to an address of this
/// machine's the internet routes to dropped; a new one from an address a
/// threat feed lists, on a machine that forwards for others (decision
/// 0092); and the SYN proxy's second half -- the handshake answered with a
/// cookie, and its sender's answer checked.
fn screened(config: &Config) -> Vec<Rule> {
    let mut out = Vec::new();
    let new_or_untracked = || make::state(&[states::NEW, states::UNTRACKED]);
    out.extend(headed(
        places(config)
            .into_iter()
            .map(|(name, _)| {
                Rule::of(vec![
                    make::names(Field::InputInterface, &[name]),
                    new_or_untracked(),
                    local_here(),
                    make::update(format!("{OWN}.{name}"), Field::Ipv4Destination, None),
                ])
            })
            .collect(),
        "This machine's address on each of its ways out, as what arrives by\n\
         one asks for it: what it sends from there leaves by that one.",
    ));
    out.extend(forged(config));
    let exempt = exempted(config);
    for feed in atomos_config::threats::blocking(config) {
        let (set, word) = (atomos_feeds::sets::blocked(feed), feed.word());
        let mut terms = vec![new_or_untracked()];
        terms.extend(exempt.clone());
        terms.extend([
            make::member(Field::Ipv4Source, set),
            make::counter(format!("repelled.{word}")),
            DROP,
        ]);
        out.push(Rule::of(terms).headed(format!(
            "A new conversation from an address {} lists (decision 0092){}.",
            feed.provider(),
            if exempt.is_none() {
                ""
            } else {
                ", but\nthe administrators' way in, which no set filled at run time may cut\n\
                 (A-8 (a), roadmap M21.24)"
            }
        )));
    }
    // Before the proxy, the SYN of an address past the port's ceiling a
    // moment ago, refused where its client sees it -- but on a port that is
    // an administrators' way in, where nothing is remembered (A-8 (a)).
    let proxied = filtering::proxied(config);
    let forgotten = forgotten_ports(config);
    let mut proxy: Vec<Rule> = proxied
        .iter()
        .filter(|opening| !forgotten.contains(&opening.port))
        .map(|opening| refused(&opening.network, opening.port))
        .collect();
    proxy.extend(proxied.into_iter().map(|opening| {
        Rule::of(vec![
            make::names(Field::InputInterface, &[opening.network.as_str()]),
            make::family(families::IPV4),
            make::port(Field::TcpDestinationPort, opening.port),
            local_here(),
            make::state(&[states::INVALID, states::UNTRACKED]),
            Term::Verdict(Verdict::Synproxy(Synproxy {
                mss: filtering::PROXIED_MSS,
                window_scale: WINDOW_SCALE,
                timestamp: true,
                selective: true,
            })),
        ])
        .commented(opening.because)
    }));
    out.extend(headed(
        proxy,
        "The SYN proxy: a handshake answered with a cookie, and the sender's\n\
         answer to it checked, before the service or the tracker hears of\n\
         it; the checked handshake reaches the service over the loopback.\n\
         Its segment size is one the narrowest common path holds, as it\n\
         answers before it knows the path. Before it, the SYN of an\n\
         address past the port's ceiling a moment ago is refused, where\n\
         its client sees it (decision 0465).",
    ));
    out
}

/// On each network the internet reaches into, a new conversation from a
/// bogon to an address of this machine's the internet routes to, dropped
/// and counted; over IPv6 where it is on, the same of its bogons.
fn forged(config: &Config) -> Vec<Rule> {
    let mut rules = Vec::new();
    for network in config
        .networks
        .iter()
        .filter(|network| network.marked_exposed().is_some())
    {
        let name = &network.name.value;
        rules.push(
            Rule::of(vec![
                make::names(Field::InputInterface, &[name.as_str()]),
                make::state(&[states::NEW, states::UNTRACKED]),
                make::member(Field::Ipv4Source, BOGONS),
                make::not_member(Field::Ipv4Destination, BOGONS),
                COUNTER,
                DROP,
            ])
            .headed(format!(
                "On {name}, which the internet reaches into: a new conversation from\n\
                 an address no internet sender has, to one of this machine's that\n\
                 the internet routes to, is a forgery. Where this machine's own\n\
                 address there is one the internet does not route, what is in front\n\
                 of it is a private realm -- a provider's own network, a laboratory\n\
                 -- whose addresses are its neighbours'."
            )),
        );
    }
    if ipv6::taken_anywhere(config) {
        let bogons = format!("{BOGONS}{SIXTY_FOUR}");
        rules.push(
            Rule::of(vec![
                make::state(&[states::NEW]),
                make::member(Field::Ipv6Source, bogons.as_str()),
                make::not_member(Field::Ipv6Destination, bogons.as_str()),
                COUNTER,
                DROP,
            ])
            .headed(
                "Over IPv6, where it is on: a new conversation from an address no\n\
                 internet sender has, to one of this machine's that the internet\n\
                 routes to, is a forgery -- a neighbour's link-local or unique-local\n\
                 address asks this machine's own of the same kind.",
            ),
        );
    }
    rules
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
    /// The account whose socket answers it: root's, which `sshd` accepts
    /// its connections as; none for `WireGuard`, whose socket is the
    /// kernel's own.
    answered_by: Option<&'static str>,
    /// What it is, as the proof's refusal says it.
    because: String,
}

/// The account `sshd` runs and accepts its connections as, whose socket
/// answers every administrator who comes in by SSH (`crate::ssh`).
const SSHD_ACCOUNT: &str = "root";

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
        // Whether an administrator comes in by it, and then the account
        // whose socket answers: every kind named, so that one added later
        // is decided here -- a way in whose answers a process's socket
        // sends, modelled as the kernel's own, would be said to leave where
        // `meta skuid` drops it.
        let answered_by = match opening.of() {
            Of::Ssh => Some(Some(SSHD_ACCOUNT)),
            Of::WireGuard(network) if reached.contains(&network.as_str()) => Some(None),
            Of::WireGuard(_)
            | Of::Resolver
            | Of::ResolverOverTcp
            | Of::ResolverOverTls
            | Of::Dhcp
            | Of::Clock
            | Of::ClockKeys
            | Of::Receiver
            | Of::Link(_)
            | Of::Service(_)
            | Of::Backup(_)
            | Of::Failover(_)
            | Of::Reflector
            | Of::Cluster(_) => None,
        };
        let Some(answered_by) = answered_by else {
            continue;
        };
        for network in config
            .networks
            .iter()
            .filter(|network| network.name.value == opening.network())
        {
            for device in config.interfaces(opening.network()) {
                ways.push(WayIn {
                    because: match opening.of() {
                        Of::Ssh => format!("ssh on {}", device.name),
                        _ => format!("{} on {}", opening.because(), device.name),
                    },
                    device: device.name,
                    network,
                    protocol: opening.protocol(),
                    port: opening.port(),
                    answered_by,
                });
            }
        }
    }
    ways
}

/// The match that keeps the administrators' ways in out of a threat feed's
/// drop, `iifname . meta l4proto . th dport != { ... }`; none where there
/// is none.
fn exempted(config: &Config) -> Option<Term> {
    let ways: Vec<Vec<Values>> = administrators(config)
        .into_iter()
        .map(|way| {
            vec![
                make::named(&[way.device.as_str()]),
                Values::Intervals(vec![Interval::of(transport(way.protocol).number())]),
                Values::Intervals(vec![Interval::of(way.port.into())]),
            ]
        })
        .collect();
    (!ways.is_empty()).then(|| {
        Term::Match(Match::Concatenation {
            fields: vec![
                Field::InputInterface,
                Field::Protocol,
                Field::TransportDestinationPort,
            ],
            negated: true,
            tuples: ways,
        })
    })
}

/// The transport `protocol` is.
fn transport(protocol: Protocol) -> Transport {
    match protocol {
        Protocol::Tcp => Transport::Tcp,
        Protocol::Udp => Transport::Udp,
    }
}

/// What the set of bogons is named in the ruleset.
const BOGONS: &str = "bogons";

/// What the early chain drops of what the internet sends a service
/// narrowed to countries (decision 0092): a packet to one of its ports on
/// a network the internet reaches into, for an address of this machine's
/// there, from outside the countries -- before the tracker or the SYN
/// proxy hears of it, and counted by the service's name.
fn narrowed(openings: &[Opening]) -> Vec<Rule> {
    headed(
        openings
            .iter()
            .filter_map(|opening| {
                let (set, service) = opening.countries.as_ref()?;
                Some(Rule::of(vec![
                    make::names(Field::InputInterface, &[opening.from.as_str()]),
                    make::family(families::IPV4),
                    make::port(destination_port(opening.protocol), opening.port),
                    local_here(),
                    make::not_member(Field::Ipv4Source, set.as_str()),
                    make::counter(format!("narrowed.{service}")),
                    DROP,
                ]))
            })
            .collect(),
        "What the internet sends a service narrowed to countries, from\n\
         outside them, by DB-IP's database (decision 0092): the set holds\n\
         the database the image carries until a version fetched is loaded.\n\
         IPv6 never reaches a network the internet reaches into (F06).",
    )
}

/// What the table declares for the threat feeds and the countries
/// (decision 0092): a set of each feed the firewall drops by, empty until
/// the loader fills it, and its three counters -- what a client sent to
/// it, what it sent through this machine, and what it sent to this machine
/// itself, each chain's apart; and a set of each set of countries a service
/// is narrowed to, declared empty and filled from the image's floor, and a
/// counter of each service narrowed. None on a machine that does neither.
fn reputation(config: &Config, table: &mut Table) {
    for feed in atomos_config::threats::blocking(config) {
        let word = feed.word();
        let mut set = Set::new(atomos_feeds::sets::blocked(feed), Key::Ipv4).commented(format!(
            "What {} lists, filled by atomos-feeds-sets from\n\
             the version kept (decision 0092) --\n\
             {}.",
            feed.provider(),
            feed.lists(),
        ));
        set.interval = true;
        table.sets.push(set);
        for kind in ["dropped", "refused", "repelled"] {
            table.counters.push(Counter {
                name: format!("{kind}.{word}"),
                line: 0,
                comment: None,
            });
        }
    }
    for countries in atomos_config::threats::narrowings(config) {
        let mut set = Set::new(atomos_config::threats::country_set(&countries), Key::Ipv4)
            .commented(format!(
                "The networks DB-IP locates in {}: the image's floor, until\n\
                 atomos-feeds-sets loads a version believed (decision 0092).",
                countries.join(", ")
            ));
        set.interval = true;
        table.sets.push(set);
    }
    for service in &config.services {
        if atomos_config::threats::countries_of(service).is_empty()
            || atomos_config::threats::exposed(config, service).is_empty()
        {
            continue;
        }
        table.counters.push(Counter {
            name: format!("narrowed.{}", service.name.value),
            line: 0,
            comment: None,
        });
    }
}

/// What the forward chain drops by the threat feeds (decision 0092): a new
/// connection a client of a network this machine forwards for makes to an
/// address a feed lists -- logged at most ten a second with the client's
/// address, which the journal keeps, and counted -- and one from such an
/// address. None where the machine drops by no feed.
fn blocked(config: &Config) -> Vec<Rule> {
    let mut out = Vec::new();
    for feed in atomos_config::threats::blocking(config) {
        let (set, word) = (atomos_feeds::sets::blocked(feed), feed.word());
        out.extend([
            Rule::of(vec![
                make::member(Field::Ipv4Destination, set.as_str()),
                make::limit(Rate::within(10, Per::Second).burst(20)),
                make::log(format!("atomos-blocked {word}: ")),
            ]),
            Rule::of(vec![
                make::member(Field::Ipv4Destination, set.as_str()),
                make::counter(format!("dropped.{word}")),
                DROP,
            ]),
            Rule::of(vec![
                make::member(Field::Ipv4Source, set.as_str()),
                make::counter(format!("refused.{word}")),
                DROP,
            ]),
        ]);
    }
    headed(
        out,
        "A new connection to or from an address a threat feed lists: a\n\
         botnet's controller, a hijacked netblock (decision 0092). What a\n\
         client sends is logged with its address, ten a second at most.",
    )
}

/// What the early chains and the input chain refer to, declared on the
/// table: the set of bogons, where a network the internet reaches into is
/// ([`filtering::BOGONS`], intervals); the links IPv6 is taken on; this
/// machine's own addresses on each of several ways out ([`OWN`]); on a
/// member of a cluster its own pods' addresses; the timeout of what it
/// translates ([`TRANSLATED`]); and the SYN proxy's thresholds, a limit for
/// each port, the least table's, which the owner sizes to the table in
/// force as it loads them ([`rules::Sized`]).
fn objects(config: &Config, table: &mut Table) -> Result<(), Error> {
    if config
        .networks
        .iter()
        .any(|network| network.marked_exposed().is_some())
    {
        let mut bogons = Set::new(BOGONS, Key::Ipv4).commented(
            "What no sender on the internet has: the IANA special-purpose\n\
             registry's blocks that are not globally reachable (RFC 6890), and\n\
             multicast, which is never a source. Constant: nothing changes it\n\
             while the ruleset holds it, so the proof before the version\n\
             reads it as written (decision 0309).",
        );
        bogons.constant = true;
        bogons.interval = true;
        bogons.elements = Some(Values::Intervals(ipv4s(&filtering::bogons())?));
        table.sets.push(bogons);
    }
    table.sets.push(ipv6_links(config));
    if ipv6::taken_anywhere(config) {
        let mut bogons = Set::new(format!("{BOGONS}{SIXTY_FOUR}"), Key::Ipv6).commented(
            "What no sender on the internet has over IPv6: the IANA special-purpose\n\
             registry's blocks that are not globally reachable (RFC 6890), and\n\
             all but the global unicast space, 2000::/3 (RFC 4291 2.4). Constant,\n\
             as the set over IPv4 is (decision 0309).",
        );
        bogons.constant = true;
        bogons.interval = true;
        bogons.elements = Some(Values::Intervals(ipv6_intervals(&ipv6::bogons())?));
        table.sets.push(bogons);
    }
    for (name, _) in places(config) {
        let mut own = Set::new(format!("{OWN}.{name}"), Key::Ipv4).commented(format!(
            "This machine's addresses on {name}, one of its ways out, as what\n\
             arrives asks for them: one handed out may change."
        ));
        own.size = Some(16);
        table.sets.push(OWN_KEPT.on(own));
    }
    if config.cluster.is_some() {
        let mut pods = Set::new(PODS_OWN, Key::Ipv4).commented(
            "The addresses this member's own pods send from: its subnet of the\n\
             pods' range, as k3s's flannel says it at every start, which k3s's\n\
             unit gives the set (decision 0148).",
        );
        pods.interval = true;
        table.sets.push(pods);
    }
    if !filtering::translated(config).is_empty() {
        table.timeouts.push(Timeout {
            name: TRANSLATED.to_owned(),
            line: 0,
            comment: Some(
                "A connection this machine translates, remembered idle for two hours\n\
                 and four minutes: the least RFC 5382 allows a translator, and longer\n\
                 than TCP's keepalive. Every other keeps the kernel's five days."
                    .to_owned(),
            ),
            protocol: TimedProtocol::Tcp,
            policy: vec![(TimedState::Established, filtering::ESTABLISHED_SECONDS)],
        });
    }
    table.limits.extend(handshakes(config));
    Ok(())
}

/// The SYN proxy's thresholds, a limit for each port it answers: for the
/// least table, of [`CONNECTION_TABLE`] entries, which the owner puts the
/// threshold of the table in force in the place of as it loads them
/// ([`rules::Sized`], [`rules::threshold`]). None where no port is
/// proxied.
fn handshakes(config: &Config) -> Vec<rules::Limit> {
    let proxied = filtering::proxied(config);
    let openings = proxied.len();
    let rate = rules::threshold(u64::from(CONNECTION_TABLE), openings);
    proxied
        .into_iter()
        .enumerate()
        .map(|(at, opening)| rules::Limit {
            name: opening.limit,
            line: 0,
            comment: (at == 0).then(|| {
                "The SYN proxy's thresholds, a limit for each port: the least\n\
                 table's, which atomos-firewall sizes to the table in force."
                    .to_owned()
            }),
            rate: Rate::over(rate, Per::Second),
            sized: Some(rules::Sized { openings }),
        })
        .collect()
}

/// Everything the configuration asks to be reachable, and nothing else --
/// [`atomos_config::openings`], each with how much of it one client may have,
/// so that the rule in the image says why it exists and the one above it how
/// much.
fn openings(config: &Config) -> Vec<Opening> {
    atomos_config::openings::openings(config)
        .into_iter()
        .map(|opening| {
            let flood = flood(config, &opening);
            let proxied = filtering::is_proxied(config, &opening);
            let peer = opening.of().peer().map(str::to_owned);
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
fn flood(config: &Config, opening: &atomos_config::openings::Opening) -> Flood {
    let from = opening.network();
    let set = match opening.of() {
        Of::Resolver => format!("served.dns.{from}"),
        Of::ResolverOverTcp => format!("served.dns_tcp.{from}"),
        Of::ResolverOverTls => format!("served.dns_tls.{from}"),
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
    let answered = match opening.of() {
        Of::WireGuard(network) => Some(Answered {
            peers: config
                .wireguard
                .iter()
                .filter(|access| access.network.value == *network)
                .map(|access| access.peers.value.len())
                .sum(),
            fixed: None,
        }),
        Of::Link(name) => Some(Answered {
            peers: 1,
            fixed: config
                .links
                .iter()
                .find(|link| link.name == *name)
                .and_then(|link| link.peer.fixed_address()),
        }),
        _ => None,
    };
    Flood {
        set,
        limit: *opening.limit(),
        by_prefix: *opening.of() == Of::Receiver,
        answered,
        begun_at_once: opening.handshakes_begun_at_once(),
    }
}

/// The set an echo's ceiling counts in, on `network`: named like every set
/// the ruleset declares.
fn echo_set(network: &str) -> String {
    format!("echo.{network}")
}

/// The sites' agreement group's client and peer ports (decision 0081 as
/// amended 2026-12-31), on a machine that holds a seat of it, to the other
/// seats alone: from each of their addresses, on whatever interface the
/// reverse-path filter in `early` takes it from -- a link's other end over
/// the link, which `WireGuard` holds to its key, and a seat behind another
/// site's router routed through the link, as the link's networks are; a
/// seat of the same site on the network they share. Nothing else reaches
/// either port; who may speak there the sites' authorities say, by the
/// certificate etcd asks of every client and peer.
///
/// # Errors
///
/// [`Error::Unsupported`]: a seat's address is none the ruleset's IPv4
/// source holds -- an IPv6 one, which no rule of the input chain's over
/// IPv4 could name.
fn sites_group(config: &Config) -> Result<Vec<Rule>, Error> {
    use atomos_node::sites::{CLIENT_PORT, PEER_PORT};
    // None where no seat is laid; a group of one -- its founder alone --
    // opens nothing either.
    let others: Vec<String> = config.laid_seat().map_or_else(Vec::new, |group| {
        group
            .seats
            .iter()
            .filter(|seat| seat.machine != group.machine)
            .flat_map(|seat| seat.addresses.iter().map(ToString::to_string))
            .collect()
    });
    if others.is_empty() {
        return Ok(Vec::new());
    }
    Ok(vec![
        Rule::of(vec![
            make::is(Field::Ipv4Source, &ipv4s(&others)?),
            make::ports(Field::TcpDestinationPort, &[CLIENT_PORT, PEER_PORT]),
            ACCEPT,
        ])
        .headed("The sites' agreement group, to its other seats alone."),
    ])
}

/// A count and what it counts, as a person says it: `1 opening`, `6 openings`.
fn counted(count: usize, what: &str) -> String {
    if count == 1 {
        format!("1 {what}")
    } else {
        format!("{count} {what}s")
    }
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
fn arrival(config: &Config) -> Result<Vec<Rule>, Error> {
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
        // A link's tunnel has its end's address on the first network of its
        // own the link names (Q-274, realuse-r12-1): the two are asked
        // together as well.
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
    let mut out = pods_to_their_member(config)?;
    let every = Term::Match(Match::Destination {
        per_interface: true,
        negated: true,
        kinds: vec![
            AddressKind::Local,
            AddressKind::Broadcast,
            AddressKind::Multicast,
        ],
    });
    if joined.is_empty() {
        out.push(Rule::of(vec![every, DROP]));
        return Ok(out);
    }
    let mut named: Vec<String> = Vec::new();
    for (wire, tunnel, ..) in &joined {
        for name in [(*wire).to_owned(), tunnel.clone()] {
            once(&mut named, name);
        }
    }
    out.push(Rule::of(vec![
        make::not_names(Field::InputInterface, &named),
        every,
        DROP,
    ]));
    for (wire, tunnel, address, why) in joined {
        out.push(
            Rule::of(vec![
                make::names(Field::InputInterface, &[wire, tunnel.as_str()]),
                local_anywhere(),
                make::is_not(Field::Ipv4Destination, &[ipv4(&address)?]),
                DROP,
            ])
            .headed(why),
        );
    }
    Ok(out)
}

/// Every pair of interfaces what crosses from one network to another
/// crosses between.
fn pairs(config: &Config, from: &str, to: &str) -> Vec<(Interface, Interface)> {
    let to = config.interfaces(to);
    config
        .interfaces(from)
        .into_iter()
        .flat_map(|from| to.iter().map(move |to| (from.clone(), to.clone())))
        .collect()
}

/// Whether `network` is one the internet reaches into -- one of several,
/// where the machine goes out by several (Q-272).
fn is_exposed(config: &Config, network: &str) -> bool {
    config.is_exposed(network)
}

/// What an IPv6 per-sender set's name ends in: the set beside its IPv4 one.
const SIXTY_FOUR: &str = ".6";

/// As many clients as a network can hold, and no memory until one of them
/// turns up: a smaller ceiling would be a set that fills up under exactly
/// the attack it is there for, and a full set matches nothing.
const HELD: u32 = 65_535;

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
/// ([Q-036](../../../../docs/QUESTIONS.md)).
fn limits(config: &Config) -> Vec<Rule> {
    let mut out = Vec::new();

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
    headed(
        out,
        "How much crosses, before what crosses: above the state check, so\n\
         that a limit counts every packet rather than the first of each\n\
         conversation. Each way on its own -- what a network sends, and the\n\
         replies it gets -- and each limit on its own; the strictest bites\n\
         first.",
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
) -> Vec<Rule> {
    let (clauses, (into, out_of), reply, said) = match way {
        Way::Egress => (carriage.sent(), (from, to), false, "egress"),
        Way::Ingress => (carriage.replied(), (to, from), true, "ingress"),
    };
    clauses
        .into_iter()
        .map(|carried| {
            let mut terms = vec![
                make::names(Field::InputInterface, &[into]),
                make::names(Field::OutputInterface, &[out_of]),
            ];
            if reply {
                terms.push(make::is(Field::ConnectionDirection, &[Interval::of(REPLY)]));
            }
            terms.extend(carried);
            terms.extend([make::named_limit(name), DROP]);
            Rule::of(terms).commented(format!("{what}, {said}"))
        })
        .collect()
}

/// `ct direction original`, by its number: the way a connection began.
const ORIGINAL: u128 = 0;

/// `ct direction reply`, by its number.
const REPLY: u128 = 1;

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

/// A transport protocol as a rule names it -- `meta l4proto`, or the
/// header its ports are in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Transport {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
    /// `ICMPv6`.
    Icmpv6,
}

impl Transport {
    /// Its number, IANA's, as `meta l4proto` reads it.
    const fn number(self) -> u128 {
        match self {
            Self::Tcp => protocols::TCP,
            Self::Udp => protocols::UDP,
            Self::Icmpv6 => protocols::ICMPV6,
        }
    }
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

    /// The protocols and ports in the way out, by the packet's own ports:
    /// each clause the terms of one rule.
    fn sent(&self) -> Vec<Vec<Term>> {
        self.clauses(ECHO_REQUEST, |protocol, ports| {
            let field = match protocol {
                Transport::Udp => Field::UdpDestinationPort,
                Transport::Tcp | Transport::Icmpv6 => Field::TcpDestinationPort,
            };
            vec![make::ports(field, ports)]
        })
    }

    /// The same in the way back, by the port the conversation began to.
    fn replied(&self) -> Vec<Vec<Term>> {
        self.clauses(ECHO_REPLY, |protocol, ports| {
            vec![
                make::protocol(&[protocol.number()]),
                make::ports(Field::OriginalDestinationPort, ports),
            ]
        })
    }

    fn clauses(
        &self,
        echo: u128,
        written: impl Fn(Transport, &[u16]) -> Vec<Term>,
    ) -> Vec<Vec<Term>> {
        if self.every {
            // No ports named means any TCP or UDP port and an echo, which
            // asks whether the other side is there (Q-255) -- and nothing
            // else, which is what "everything else is forbidden in
            // principle" looks like when it is written down rather than
            // assumed.
            return vec![
                vec![make::tcp_or_udp()],
                vec![make::is(Field::IcmpType, &[Interval::of(echo)])],
            ];
        }
        [(Transport::Tcp, &self.tcp), (Transport::Udp, &self.udp)]
            .into_iter()
            .filter(|(_, ports)| !ports.is_empty())
            .map(|(protocol, ports)| written(protocol, ports))
            .collect()
    }
}

/// The named limits the rates are, each way, declared once in the table and
/// used by every rule that counts through them.
fn named_limits(config: &Config) -> Vec<rules::Limit> {
    let mut declared = Vec::new();
    let mut declare = |name: String, rate: Option<&Spanned<units::Rate>>| {
        if let Some(rate) = rate {
            declared.push(rules::Limit {
                name,
                line: 0,
                comment: None,
                rate: named_rate(&rate.value),
                sized: None,
            });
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
}

/// A rate the configuration gives, as a named limit's: what goes over it
/// matches, of packets or of bytes.
fn named_rate(rate: &units::Rate) -> Rate {
    let per = match rate.per() {
        units::Per::Second => Per::Second,
        units::Per::Minute => Per::Minute,
        units::Per::Hour => Per::Hour,
        units::Per::Day => Per::Day,
    };
    match rate.counted() {
        units::Counted::Packets(count) => Rate::over(count, per),
        units::Counted::Bytes(bytes) => Rate::bytes_over(bytes, per),
    }
}

#[cfg(test)]
mod tests;
