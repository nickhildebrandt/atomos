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
//! | `ip saddr 127.0.0.0/8 drop`, after it | The loopback's addresses from anywhere else: CIS's anti-spoofing rule, which holds whatever sets `route_localnet` |
//! | `icmp type echo-request accept`, on a network this machine serves | An echo, which is how a client asks whether the machine that gave it its address is there; counted per client, and never on a network the internet is behind (Q-255). On an end of a link between sites, the other end's echo through it (Q-274) |
//! | `update @<set>.seen { ip saddr }`, and over IPv6 `@<set>.6.seen`, in an opening, after its port | Accepted by recording the sender in a plain set beside its ceiling's: a full set takes no new sender and its ceiling then matches nothing, so the sender is refused rather than let through uncounted. Not on the network the internet reaches into, where forged senders would fill the set and a refusing one would take every public service away |
//! | `ip saddr <subnet>` and `ip6 saddr fe80::/10` in an opening, on a network the internet is behind and does not reach into | An inward service there is accepted from the network's own IPv4 subnet and its link's IPv6 neighbours alone (Q-330): behind a router that translates addresses, IPv4 is shielded and IPv6 often is not, and a machine never relies on somebody else's firewall alone |
//! | *no other ICMP rule* | Any other ICMP from outside is not accepted. What an existing conversation needs — a fragmentation notice — is already covered by `related`, which is why this is an absence rather than a rule |
//!
//! ## What crosses between networks
//!
//! The forward chain has the same shape and a second half. Nothing crosses
//! until a route says so, and a route is **one direction**: what comes back
//! comes back as part of a conversation this machine already saw.
//!
//! Three things are written for it, in this order:
//!
//! 1. **The sets.** One per group, declared on the table rather than in a
//!    chain, so that a client is written down once and a rule says `@printers`
//!    rather than repeating a list of addresses. A group whose clients were
//!    bound to a piece of hardware is two sets.
//! 2. **The limits**, above the state check, so that they count every packet
//!    rather than the first of each conversation.
//! 3. **The permissions**, one per source set and protocol.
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
//! A user's own three levels — route, group, client — are separate and stay
//! exactly as declared; nothing invents one for a group that did not ask.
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

use atomos_config::Spanned;
use atomos_config::openings::Of;
use atomos_config::schema::Config;
use atomos_config::schema::firewall::{
    AT_ONCE, CONCURRENT, CONNECTION_TABLE, Client, Connections, Group, PER_SECOND, Protocol, Rated,
    Route, Way, bound_set, client_limit, group_limit, group_set, nft_named_limit, parse_port,
    route_limit,
};
use atomos_config::schema::networks::{Isolation, Role};
use atomos_config::schema::units::Rate;
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};
use crate::networkmanager;
use crate::systemd::{self, Changed};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "firewall";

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
}

/// How much one client may have of one opening.
///
/// **Per client**, always, where the mechanism allows it. A single ceiling that
/// one machine can exhaust is a denial of service with extra steps: the client
/// that shouts would take the service away from everybody else, which is the
/// thing a rate limit exists to prevent (§12).
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Flood {
    /// The set that remembers who has been asking, as it is named in the
    /// ruleset.
    set: String,
    /// What counts as one client.
    by: Who,
    /// The ceiling, as nftables writes it.
    rate: &'static str,
    /// What is counted.
    counting: Counting,
    /// Why this number and not another, for whoever reads the ruleset.
    because: &'static str,
}

/// What identifies one client.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Who {
    /// Its address. What almost everything is counted by.
    Address,
    /// Its hardware address.
    ///
    /// For a service a client reaches **before it has an address**: a DHCP
    /// discover comes from `0.0.0.0`, so counting by address would put every
    /// client in the world into one bucket — and the first machine to misbehave
    /// would take the address service away from the whole network.
    Hardware,
}

/// Whether a limit counts packets or conversations.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Counting {
    /// Every packet. Right for a service with no connections, where a packet
    /// *is* a request.
    EveryPacket,
    /// Only the first packet of a new conversation. Right for anything over
    /// TCP: it is what a flood looks like, and it does not put a ceiling on a
    /// transfer somebody wanted.
    NewConnection,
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
{{ sets }}{{ ceiling_sets }}{{ named_limits }}\tchain input {
\t\ttype filter hook input priority filter; policy drop;
{{ guards }}
\t\t# A reply to something this machine asked for. nftables has to be
\t\t# told this; systems that do it invisibly are systems where nobody
\t\t# knows it is happening.
\t\tct state established,related accept

\t\t# A packet that belongs to no conversation and says it does.
\t\tct state invalid drop

\t\t# The machine talking to itself, which is most of what a service does.
\t\tiif lo accept

\t\t# And only to itself: the loopback's addresses come from the loopback
\t\t# and from nowhere else. The kernel drops such a packet too, but only
\t\t# while nothing has set route_localnet.
\t\tip saddr 127.0.0.0/8 drop

\t\t# A packet for an address this machine does not have on the interface
\t\t# it came in on. Linux answers for all its addresses on every
\t\t# interface, so without this a guest could reach the resolver on the
\t\t# private network's address through the guests' interface -- past every
\t\t# opening below, which is written by interface. Broadcast stays, because
\t\t# that is how a client without an address asks for one.
{{ arrival }}
\t\t# Nothing else. No ICMP from outside but an echo on a network this
\t\t# machine serves, and what an existing conversation needs is already
\t\t# covered above.
{{ openings }}\t}

\tchain forward {
\t\ttype filter hook forward priority filter; policy drop;
{{ limits }}
\t\tct state established,related accept
\t\tct state invalid drop

{{ ceilings }}
\t\t# Between networks, nothing -- until a route in the configuration
\t\t# says otherwise, and then only that route.
{{ forwarding }}\t}

\tchain output {
\t\t# Outbound is allowed. What this machine says is its own business;
\t\t# what reaches it is not.
\t\ttype filter hook output priority filter; policy accept;
\t}
{{ translation }}}
";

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
];

/// Where the image sizes the connection table (measurement 0051).
const TABLE_SETTINGS: &str = "/etc/sysctl.d/80-atomos-connections.conf";

/// And where it has the table's module loaded before the settings are
/// applied: a setting of a module not loaded yet is no setting, and the
/// ruleset would load it only later.
const TABLE_MODULE: &str = "/etc/modules-load.d/atomos-conntrack.conf";

/// The connection table, sized by the image: as many entries and buckets as
/// every client's ceiling is a share of, whatever the machine's memory
/// would have the kernel choose (Q-156, Q-196, measurement 0051).
fn sized(build: &mut Build<'_>) -> Result<(), Error> {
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
    systemfile::install(
        build.image,
        &SystemFile {
            path: TABLE_SETTINGS.to_owned(),
            contents: format!(
                "net.netfilter.nf_conntrack_max = {CONNECTION_TABLE}\n\
                 net.netfilter.nf_conntrack_buckets = {CONNECTION_TABLE}\n"
            ),
            because: "the connection table's size, which every client's ceiling is a share of \
                      (measurement 0051)"
                .to_owned(),
        },
    )
}

/// The sets the ceilings count in: each client's forwarded connections, and
/// its new ones a second -- everyone's, and each group's that says its own.
fn ceiling_sets(config: &Config) -> String {
    let mut out = String::new();
    let mut set = |name: String, counted: &str, timeout: bool| {
        let _ = writeln!(out, "\t# {counted}");
        let _ = writeln!(out, "\tset {name} {{");
        let _ = writeln!(out, "\t\ttype ipv4_addr");
        let _ = writeln!(out, "\t\tsize 65535");
        if timeout {
            let _ = writeln!(out, "\t\tflags dynamic,timeout");
            let _ = writeln!(out, "\t\ttimeout 1m");
        } else {
            let _ = writeln!(out, "\t\tflags dynamic");
        }
        let _ = writeln!(out, "\t}}");
    };
    set(
        "atomos_concurrent".to_owned(),
        "Each client's forwarded connections, counted (Q-156).",
        false,
    );
    set(
        "atomos_new".to_owned(),
        "Each client's new forwarded connections, a second.",
        true,
    );
    for group in &config.firewall.client_groups {
        let Some(connections) = &group.connections else {
            continue;
        };
        let name = &group.name.value;
        if connections.value.concurrent.is_some() {
            set(
                concurrent_set(name),
                &format!("The {name} group's clients' forwarded connections, counted."),
                false,
            );
        }
        if connections.value.new.is_some() {
            set(
                new_set(name),
                &format!("The {name} group's clients' new forwarded connections, a second."),
                true,
            );
        }
    }
    out
}

/// What each client may have forwarded (Q-156, Q-196, measurement 0051):
/// connections at once -- a sixteenth of the table, so that no one client
/// fills it -- and new ones a second, where a page opens a hundred at once;
/// a group's own where it says, and everyone's for every other client. A
/// client is its address here, whatever binds it to its hardware.
fn ceilings(config: &Config) -> String {
    type Part = fn(&Connections) -> Option<u32>;
    let raised = |part: Part| -> Vec<(&Group, u32)> {
        config
            .firewall
            .client_groups
            .iter()
            .filter_map(|group| Some((group, part(&group.connections.as_ref()?.value)?)))
            .collect()
    };
    let concurrent = raised(|connections| connections.concurrent.as_ref().map(|n| n.value));
    let per_second = raised(Connections::new_a_second);
    let clients = |group: &Group| addresses(&group.clients.iter().collect::<Vec<_>>());
    // Everyone's ceiling holds nobody a group gives its own; an address in
    // two such groups is left out once.
    let except = |groups: &[(&Group, u32)]| -> String {
        let mut held: Vec<&Client> = groups
            .iter()
            .flat_map(|(group, _)| &group.clients)
            .collect();
        if held.is_empty() {
            return String::new();
        }
        held.sort_by(|a, b| a.address.value.cmp(&b.address.value));
        held.dedup_by(|a, b| a.address.value == b.address.value);
        format!(" ip saddr != {}", addresses(&held))
    };
    let mut out = String::new();
    for (group, n) in &concurrent {
        let name = &group.name.value;
        let _ = writeln!(
            out,
            "\t\t# Each client of the {name} group: {n} forwarded connections at once."
        );
        let _ = writeln!(
            out,
            "\t\tct state new ip saddr {} add @{} {{ ip saddr ct count over {n} }} counter drop",
            clients(group),
            concurrent_set(name)
        );
    }
    for (group, n) in &per_second {
        let name = &group.name.value;
        let _ = writeln!(
            out,
            "\t\t# Each client of the {name} group: {n} new forwarded connections a second."
        );
        let _ = writeln!(
            out,
            "\t\tct state new ip saddr {} add @{} {{ ip saddr limit rate over {n}/second burst {} \
             packets }} counter drop",
            clients(group),
            new_set(name),
            n.saturating_mul(4)
        );
    }
    let who = if concurrent.is_empty() && per_second.is_empty() {
        "Every client"
    } else {
        "Every client no group gives its own"
    };
    let _ = writeln!(
        out,
        "\t\t# {who}: {CONCURRENT} forwarded connections at once, a sixteenth of the\n\
         \t\t# connection table, and {PER_SECOND} new ones a second, {AT_ONCE} at once."
    );
    let _ = writeln!(
        out,
        "\t\tct state new{} add @atomos_concurrent {{ ip saddr ct count over {CONCURRENT} }} \
         counter drop",
        except(&concurrent)
    );
    let _ = writeln!(
        out,
        "\t\tct state new{} add @atomos_new {{ ip saddr limit rate over {PER_SECOND}/second burst \
         {AT_ONCE} packets }} counter drop",
        except(&per_second)
    );
    out
}

/// The set a group's clients' forwarded connections are counted in.
fn concurrent_set(group: &str) -> String {
    format!("atomos_concurrent_{group}")
}

/// The set a group's clients' new forwarded connections are counted in.
fn new_set(group: &str) -> String {
    format!("atomos_new_{group}")
}

/// The module.
#[derive(Debug)]
pub struct Firewall;

impl Module for Firewall {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    fn after(&self) -> &'static [&'static str] {
        // The conventions it writes through have to be registered, or the
        // declaration that this module calls them is only a comment. Where its
        // steps run is worked out from what they read and write (Q-106).
        &[apt::ID, systemd::ID]
    }

    /// nftables' unit, which this module enables itself.
    fn package_units(&self) -> &'static [&'static str] {
        &[UNIT]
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

        Ok(vec![
            apt::installing(Step::new(ID, summary, crate::limits::INSTALLS), [PACKAGE])
                .with("arrival", arrival(config))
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
                ),
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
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

        apt::install(build, &Request::of([PACKAGE])?)?;

        let rendered = ruleset(BASELINE, &context)?;

        systemfile::install(
            build.image,
            &SystemFile {
                path: RULES.to_owned(),
                contents: rendered,
                because: "§12: the firewall is always on".to_owned(),
            },
        )?;

        sized(build)?;

        // The unit is the package's; whether it starts is ours.
        systemd::enable(build.image, UNIT, "multi-user.target")?;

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
        systemd::change(
            build.image,
            &Changed {
                unit: network,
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
            },
        )
    }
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
            atomos_journal::said(&source)
        ),
    })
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
            Opening {
                from: opening.from,
                protocol: opening.protocol,
                port: opening.port,
                because: opening.because,
                flood,
            }
        })
        .collect()
}

/// How much of `opening` one client may have, by what it is for.
fn flood(opening: &atomos_config::openings::Opening) -> Flood {
    let from = &opening.from;
    // By the protocol, as everywhere: a question over TCP is a handshake and
    // several packets, and counting them all would hold a client to a
    // fraction of the rate.
    let counting = match opening.protocol {
        Protocol::Tcp => Counting::NewConnection,
        Protocol::Udp => Counting::EveryPacket,
    };
    // Named like every set the ruleset declares: see `group_set`.
    let (set, by, rate, because) = match &opening.of {
        Of::Resolver => (
            format!("served.dns.{from}"),
            Who::Address,
            DNS_RATE,
            "queries from one client",
        ),
        Of::ResolverOverTcp => (
            format!("served.dns_tcp.{from}"),
            Who::Address,
            DNS_RATE,
            "the same, over TCP",
        ),
        Of::Dhcp => (
            format!("served.dhcp.{from}"),
            Who::Hardware,
            DHCP_RATE,
            "requests from one piece of hardware, which is what a client has before it has \
             an address",
        ),
        Of::Clock => (
            format!("served.ntp.{from}"),
            Who::Address,
            NTP_RATE,
            "questions about the time from one client",
        ),
        Of::ClockKeys => (
            format!("served.nts.{from}"),
            Who::Address,
            NTS_RATE,
            "key exchanges for the clock from one client",
        ),
        Of::Ssh => (
            format!("ssh.{from}"),
            Who::Address,
            SSH_RATE,
            "attempts from one client",
        ),
        Of::Database => (
            format!("postgres.{from}"),
            Who::Address,
            DATABASE_RATE,
            "connections from one client",
        ),
        // The ceiling counts the flows a peer starts, never what they carry.
        Of::WireGuard(network) => (
            format!("wireguard.{network}"),
            Who::Address,
            WIREGUARD_RATE,
            "flows started from one address",
        ),
        Of::Link(link) => (
            format!("link.{link}"),
            Who::Address,
            WIREGUARD_RATE,
            "flows started from one address",
        ),
        // A set for each port: two ports of one service are two rules, and a
        // set is declared once.
        Of::Service(service) => (
            format!(
                "service.{service}.{}{}.{from}",
                opening.protocol.word(),
                opening.port
            ),
            Who::Address,
            SERVICE_RATE,
            match opening.protocol {
                Protocol::Tcp => "connections from one client",
                Protocol::Udp => "packets from one client",
            },
        ),
    };
    Flood {
        set,
        by,
        rate,
        counting: match opening.of {
            Of::WireGuard(_) | Of::Link(_) => Counting::NewConnection,
            _ => counting,
        },
        because,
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
const DNS_RATE: &str = "200/second burst 100 packets";

/// How often one piece of hardware may ask for an address.
///
/// A client asks when it arrives and then twice per lease. Sixty a minute is a
/// machine rebooting in a loop and still being served; it is nowhere near what
/// it takes to exhaust a pool.
const DHCP_RATE: &str = "60/minute";

/// How often one client may ask what time it is.
///
/// A client polls every sixty-four seconds at its most eager. Sixty a minute is
/// sixty times that -- and a client starting up asks several times at once
/// (chrony's `iburst`), which the burst lets through.
const NTP_RATE: &str = "60/minute burst 8 packets";

/// How often one client may agree the keys of its clock with this machine
/// (Q-263).
///
/// A client agrees them when it starts, and again when it has used up the
/// cookies they gave it -- eight, one an exchange, most of a day at its most
/// eager. Thirty a minute is a machine restarting chrony in a loop and still
/// being served, and a handshake of TLS each is a cost a flood would pay.
const NTS_RATE: &str = "30/minute";

/// How often one client may start an SSH connection, and how many at once.
///
/// A person makes one, or a few if they are careless with a terminal. Thirty a
/// minute leaves that untouched and makes a password-guessing run — which
/// cannot succeed here anyway, since there are no passwords — pointless as well
/// as slow. The burst is said rather than left to nftables' own five: the
/// prober waits on it after an SSH audit, which opens four connections
/// (atomos-testd's `AUDIT_REFILL`), and a test holds the two to the same
/// numbers.
pub const SSH_PER_MINUTE: u32 = 30;
/// See [`SSH_PER_MINUTE`].
pub const SSH_BURST: u32 = 5;
/// The two as the rule says them, which a test holds to them.
const SSH_RATE: &str = "30/minute burst 5 packets";

/// How often one address may start a `WireGuard` flow.
///
/// A peer starts one when it comes up, again when its address or its port
/// changes -- a phone moving between networks, a NAT that forgot it -- and
/// again after lying idle longer than the kernel remembers the flow. Its
/// handshakes, and everything its tunnel carries, ride the flow it started,
/// which nothing here counts. Thirty a minute leaves room for several peers
/// behind one address -- an office's NAT -- coming up together.
const WIREGUARD_RATE: &str = "30/minute";

/// How often one client may open a connection to the database (Q-264).
///
/// This project does not know what the client does with it, so the number is
/// the one that cannot plausibly be reached by using it: three hundred new
/// connections a second from one address is not a client, it is a test. It
/// counts connections rather than packets precisely because the traffic
/// *inside* a connection is the operator's business and not something to cap
/// by guess. A pool of connections opens several at once, which the burst
/// lets through.
const DATABASE_RATE: &str = "300/second burst 50 packets";

/// How often one client may reach a service of the operator's own (M3.22).
///
/// As with the database, this project does not know what the program does,
/// so the number is the one ordinary use cannot reach: a browser opens six
/// connections to a host at once, and a page of a hundred files a few dozen;
/// three hundred new connections a second from one address, fifty at once,
/// is not a person. It counts connections over TCP, never what is inside
/// one; over UDP every packet, which a service that streams over UDP may
/// find too few -- the next slice's to say, with a field of its own if one
/// is needed.
const SERVICE_RATE: &str = "300/second burst 50 packets";

/// How many echoes one client may send this machine (Q-255).
///
/// `ping` sends one a second; a monitor that watches a few addresses sends a
/// few. Ten a second, and twenty at once, leaves both untouched and makes
/// this machine no use to somebody who would have it answer a flood.
const ECHO_RATE: &str = "10/second burst 20 packets";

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
        let (ipv4, ipv6) = match opening.flood.by {
            Who::Address => (
                format!("update @{set}{SEEN} {{ ip saddr }}"),
                Some(format!(
                    "update @{set}{SIXTY_FOUR}{SEEN} {{ {} }}",
                    ipv6_sender(config, &opening.from).0
                )),
            ),
            Who::Hardware => (format!("update @{set}{SEEN} {{ ether saddr }}"), None),
        };
        for device in reached_over(config, opening) {
            let (protocol, port) = (opening.protocol.word(), opening.port);
            if exposed {
                let _ = writeln!(
                    out,
                    "\t\tiifname \"{device}\" {protocol} dport {port} accept\t# {}",
                    opening.because
                );
                continue;
            }
            let (from_ipv4, from_ipv6) = match &within {
                Some(subnet) => (
                    format!(" ip saddr {subnet}"),
                    format!(" ip6 saddr {}", atomos_config::openings::LINK_LOCAL),
                ),
                None => (String::new(), String::new()),
            };
            let _ = writeln!(
                out,
                "\t\tiifname \"{device}\"{from_ipv4} {protocol} dport {port} {ipv4} accept\t# {}{}",
                opening.because,
                if within.is_some() {
                    ", from the network's own subnet"
                } else {
                    ""
                }
            );
            if let Some(ipv6) = &ipv6 {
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
    /// does, a tunnel's does not -- so a client bound to its hardware never
    /// comes over a tunnel, and no rule about one is written there.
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
    let joined: Vec<(&str, String, &str, String)> = config
        .networks
        .iter()
        .filter_map(|network| {
            let tunnel = config.beside(network)?;
            let address = network.address.value.split('/').next()?;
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
            let address = link.address.split('/').next()?;
            let why = format!(
                "{wire} and the link {} have this machine's address on {wire} alike.",
                link.name
            );
            Some((wire.as_str(), link.name.clone(), address, why))
        }))
        .collect();
    let every = "fib daddr . iif type != { local, broadcast, multicast } drop";
    if joined.is_empty() {
        return format!("\t\t{every}\n");
    }
    let mut named: Vec<String> = Vec::new();
    for (wire, tunnel, ..) in &joined {
        for name in [format!("\"{wire}\""), format!("\"{tunnel}\"")] {
            once(&mut named, name);
        }
    }
    let mut out = format!("\t\tiifname != {{ {} }} {every}\n", named.join(", "));
    for (wire, tunnel, address, why) in joined {
        let _ = writeln!(
            out,
            "\t\t# {why}\n\
             \t\tiifname {{ \"{wire}\", \"{tunnel}\" }} fib daddr type local ip daddr != {address} drop"
        );
    }
    out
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
        .filter(|device| device.wired || opening.flood.by == Who::Address)
        .map(|device| device.name)
        .collect()
}

/// The groups as named sets, declared once for the whole table.
///
/// A group is a set rather than a list of rules because that is what it is: a
/// name for some clients, which routes then narrow themselves to. One set per
/// group means a client is written down once, and a rule that uses the group
/// says `@name` — which is also what somebody reading the running ruleset
/// sees, rather than a repeated list of addresses they have to recognise.
///
/// A group is **one set, or two**. A client the configuration bound to a piece
/// of hardware has to match on both halves, and nftables says that with a
/// concatenated type — so the bound clients are a set of their own,
/// `group.<name>.bound`, and the rest are `group.<name>`. Splitting them is what makes the
/// binding real: one set of addresses would permit a bound client whatever
/// hardware it came from, which is the thing the `mac` field exists to refuse.
fn sets(config: &Config, openings: &[Opening]) -> String {
    let mut out = String::new();

    for group in &config.firewall.client_groups {
        let (loose, bound) = split(group);
        let name = &group.name.value;
        let network = &group.network.value;

        if !loose.is_empty() {
            let _ = writeln!(
                out,
                "\t# The {name} group: clients on {network}, which a route may narrow itself to."
            );
            let _ = writeln!(out, "\tset {} {{", group_set(name));
            let _ = writeln!(out, "\t\ttype ipv4_addr");
            let _ = writeln!(
                out,
                "\t\telements = {{ {} }}",
                loose
                    .iter()
                    .map(|client| client.address.value.clone())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            let _ = writeln!(out, "\t}}");
        }

        if !bound.is_empty() {
            let _ = if loose.is_empty() {
                writeln!(
                    out,
                    "\t# The {name} group: clients on {network}, each of which has to come from \
                     the hardware it said."
                )
            } else {
                writeln!(
                    out,
                    "\t# ...and the ones in {name} that also have to come from the hardware \
                     they said."
                )
            };
            let _ = writeln!(out, "\tset {} {{", bound_set(name));
            let _ = writeln!(out, "\t\ttype ether_addr . ipv4_addr");
            let _ = writeln!(
                out,
                "\t\telements = {{ {} }}",
                bound
                    .iter()
                    .map(|client| {
                        let mac = client.mac.as_ref().map_or("", |mac| mac.value.as_str());
                        format!("{mac} . {}", client.address.value)
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            let _ = writeln!(out, "\t}}");
        }
        out.push('\n');
    }

    // And one per opening, which is where a rate limit keeps its count. These
    // are written rather than declared by anybody: §12 says every service is
    // rate limited and that nobody has to switch it on.
    for opening in openings {
        out.push_str(&sender_sets(config, opening));
    }
    for network in atomos_config::openings::echoed(config) {
        let _ = writeln!(
            out,
            "\t# On {network}: echoes from one client, counted per packet at {ECHO_RATE}.\n\
             \tset {} {{\n\t\ttype ipv4_addr\n\t\tsize 65535\n\t\tflags dynamic,timeout\n\
             \t\ttimeout {IDLE}\n\t}}\n",
            echo_set(network)
        );
        let _ = writeln!(out, "{}", seen_set(&echo_set(network), "ipv4_addr"));
    }
    out
}

/// How an IPv6 sender on `network` is counted, and what that is called.
///
/// From the internet, by the /64 it is in: the least network an IPv6 sender
/// has (RFC 6177), and counted by its address alone one sender would be as
/// many clients as the addresses it takes. On any other network, by its
/// address: there every client of the network shares one /64, and a count
/// by it would let one client use up every other's allowance.
fn ipv6_sender(config: &Config, network: &str) -> (String, &'static str) {
    if is_exposed(config, network) {
        (
            format!("ip6 saddr and {PREFIX_64}"),
            "/64, the least a sender has",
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
        opening.flood.because,
        match opening.flood.counting {
            Counting::EveryPacket => "packet",
            Counting::NewConnection => "new connection",
        },
        opening.flood.rate
    );
    let _ = writeln!(out, "\tset {} {{", opening.flood.set);
    let _ = writeln!(
        out,
        "\t\ttype {}",
        match opening.flood.by {
            Who::Address => "ipv4_addr",
            Who::Hardware => "ether_addr",
        }
    );
    // As many clients as a network can hold, and no memory until one of
    // them turns up: a smaller ceiling would be a set that fills up under
    // exactly the attack it is there for, and a full set matches nothing.
    let _ = writeln!(out, "\t\tsize 65535");
    let _ = writeln!(out, "\t\tflags dynamic,timeout");
    // Longer than the longest window a limit uses, because the entry *is*
    // the count: one that expired mid-window would hand the client a fresh
    // allowance.
    let _ = writeln!(out, "\t\ttimeout {IDLE}");
    let _ = writeln!(out, "\t}}\n");
    // The same over IPv6, in a set of its own: see `ipv6_sender`.
    if opening.flood.by == Who::Address {
        let _ = writeln!(
            out,
            "\t# The same over IPv6, counted per {}.\n\
             \tset {}{SIXTY_FOUR} {{\n\t\ttype ipv6_addr\n\t\tsize 65535\n\
             \t\tflags dynamic,timeout\n\t\ttimeout {IDLE}\n\t}}\n",
            ipv6_sender(config, &opening.from).1,
            opening.flood.set
        );
    }
    // Where a full set refuses, the senders accepted: a plain set beside
    // each one the ceiling counts in -- a lookup in a set whose elements
    // carry a limit matches nothing, and an update into a full plain set
    // fails, so the accept that makes it refuses.
    if !is_exposed(config, &opening.from) {
        let (ipv4, ipv6) = match opening.flood.by {
            Who::Address => ("ipv4_addr", true),
            Who::Hardware => ("ether_addr", false),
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
         \tset {of}{SEEN} {{\n\t\ttype {kind}\n\t\tsize 65535\n\t\tflags dynamic,timeout\n\
         \t\ttimeout {IDLE}\n\t}}\n"
    )
}

/// How long a client is remembered after it stops asking.
const IDLE: &str = "10m";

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
    for opening in openings {
        let new = match opening.flood.counting {
            Counting::EveryPacket => "",
            Counting::NewConnection => " ct state new",
        };
        let key = match opening.flood.by {
            Who::Address => "ip saddr",
            Who::Hardware => "ether saddr",
        };
        for device in reached_over(config, opening) {
            let _ = writeln!(
                out,
                "\t\tiifname \"{device}\" {} dport {}{new} update @{} {{ {key} limit rate over {} }} drop\t# {}",
                opening.protocol.word(),
                opening.port,
                opening.flood.set,
                opening.flood.rate,
                opening.flood.because
            );
            if opening.flood.by == Who::Address {
                let (key, per) = ipv6_sender(config, &opening.from);
                let _ = writeln!(
                    out,
                    "\t\tiifname \"{device}\" {} dport {}{new} update @{}{SIXTY_FOUR} {{ {key} limit \
                     rate over {} }} drop\t# the same over IPv6, per {per}",
                    opening.protocol.word(),
                    opening.port,
                    opening.flood.set,
                    opening.flood.rate,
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
                 {ECHO_RATE} }} drop\t# echoes from one client",
                device.name,
                echo_set(network)
            );
        }
    }
    out
}

/// A group's clients, as the two sets they become: the ones named by address
/// alone, and the ones also bound to a piece of hardware.
fn split(group: &Group) -> (Vec<&Client>, Vec<&Client>) {
    group
        .clients
        .iter()
        .partition(|client| client.mac.is_none())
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
/// The three levels — client, group, route — are separate named limits, each
/// counting on its own. Nothing is summed, so the strictest bites first and
/// none of them widens anything: a limit can only ever drop (§11b). A group's
/// and a client's are counted by the routes narrowed to the group and nothing
/// else, one bucket each way however many routes those are; on each pair, what
/// those routes carry together, so that no packet is counted twice.
///
/// A rate counts **packets**, which is what nftables counts and what
/// `<count>/<window>` says without a unit
/// ([Q-036](../../../docs/QUESTIONS.md)).
fn limits(config: &Config) -> String {
    let mut out: Vec<String> = Vec::new();

    for group in &config.firewall.client_groups {
        let pairs_of_group = narrowed_to(config, group);
        let name = &group.name.value;
        for client in &group.clients {
            let Some(rated) = client.rated() else {
                continue;
            };
            let ip = &client.address.value;
            let (sent, replied) = (
                vec![format!(" ip saddr {ip}")],
                vec![format!(" ct original ip saddr {ip}")],
            );
            for (way, (from, to, carriage)) in held(rated, &pairs_of_group) {
                for (from, to) in pairs(config, from, to) {
                    // A client bound to its hardware is on the wire alone.
                    if client.mac.is_some() && !from.wired {
                        continue;
                    }
                    out.extend(through(
                        way,
                        (&from.name, &to.name),
                        (&sent, &replied),
                        carriage,
                        (
                            &client_limit(name, ip, way),
                            &format!("one client in {name}"),
                        ),
                    ));
                }
            }
        }
        let Some(rated) = group.rated() else { continue };
        for (way, (from, to, carriage)) in held(rated, &pairs_of_group) {
            for (from, to) in pairs(config, from, to) {
                out.extend(through(
                    way,
                    (&from.name, &to.name),
                    (&sent_by(group, from.wired), &replied_to(group, from.wired)),
                    carriage,
                    (&group_limit(name, way), &format!("{name} together")),
                ));
            }
        }
    }

    // What the entry permits, counted together: each of its rules -- a TCP
    // and a UDP one, a loose and a bound set -- goes through the one named
    // limit, so one ceiling stays one (Q-095). Not the pair's traffic as a
    // whole: a rate on the web for everyone does not slow the administrators'
    // SSH beside it.
    for route in &config.firewall.routes {
        let Some(rated) = route.rated() else { continue };
        let carriage = Carriage::of(route);
        for (from, to) in pairs(config, &route.from.value, &route.to.value) {
            let (sent, replied) = if route.client_groups.is_empty() {
                (vec![String::new()], vec![String::new()])
            } else {
                let groups = groups_of(config, route);
                (
                    groups
                        .iter()
                        .flat_map(|group| sent_by(group, from.wired))
                        .collect(),
                    groups
                        .iter()
                        .flat_map(|group| replied_to(group, from.wired))
                        .collect(),
                )
            };
            for way in Way::BOTH {
                if rated.way(way).is_none() {
                    continue;
                }
                out.extend(through(
                    way,
                    (&from.name, &to.name),
                    (&sent, &replied),
                    &carriage,
                    (&route_limit(route, way), "what this entry permits"),
                ));
            }
        }
    }

    // Two routes may narrow one group to the same pair with the same ports;
    // their rules are then one rule, and a packet goes through it once.
    let mut seen = std::collections::BTreeSet::new();
    out.retain(|line| seen.insert(line.clone()));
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

/// The ways a rate holds, each with every pair the rate is counted on.
fn held<'a>(
    rate: Rated<'_>,
    pairs: &'a [(String, String, Carriage)],
) -> Vec<(Way, (&'a str, &'a str, &'a Carriage))> {
    Way::BOTH
        .into_iter()
        .filter(|way| rate.way(*way).is_some())
        .flat_map(|way| {
            pairs
                .iter()
                .map(move |(from, to, carriage)| (way, (from.as_str(), to.as_str(), carriage)))
        })
        .collect()
}

/// The rules that count one way of one pair through a named limit: one per
/// source clause and per protocol carried.
///
/// The way out is matched as the route's own rules match it; the way back by
/// what conntrack recorded of how the conversation began -- who began it, and
/// to which port -- because a reply carries neither as its own.
fn through(
    way: Way,
    (from, to): (&str, &str),
    (sent, replied): (&[String], &[String]),
    carriage: &Carriage,
    (name, what): (&str, &str),
) -> Vec<String> {
    let mut out = Vec::new();
    match way {
        Way::Egress => {
            for source in sent {
                for carried in carriage.sent() {
                    out.push(format!(
                        "\t\tiifname \"{from}\" oifname \"{to}\"{source} {carried} limit name \
                         \"{name}\" drop\t# {what}, egress\n"
                    ));
                }
            }
        }
        Way::Ingress => {
            for source in replied {
                for carried in carriage.replied() {
                    out.push(format!(
                        "\t\tiifname \"{to}\" oifname \"{from}\" ct direction reply{source} \
                         {carried} limit name \"{name}\" drop\t# {what}, ingress\n"
                    ));
                }
            }
        }
    }
    out
}

/// What a group's clients send from, as the route's rules match it: a clause
/// per set -- and on a tunnel the loose set's alone, since a client bound to
/// its hardware is never there.
fn sent_by(group: &Group, wired: bool) -> Vec<String> {
    let (loose, bound) = split(group);
    let name = &group.name.value;
    let mut out = Vec::new();
    if !loose.is_empty() {
        out.push(format!(" ip saddr @{}", group_set(name)));
    }
    if wired && !bound.is_empty() {
        out.push(format!(" ether saddr . ip saddr @{}", bound_set(name)));
    }
    out
}

/// The replies to a group's clients, by who began the conversation. A reply
/// comes from the other network's side, so a client's hardware address is not
/// in it: the bound clients are their addresses, which the way out has held to
/// their hardware already.
fn replied_to(group: &Group, wired: bool) -> Vec<String> {
    let (loose, bound) = split(group);
    let mut out = Vec::new();
    if !loose.is_empty() {
        out.push(format!(
            " ct original ip saddr @{}",
            group_set(&group.name.value)
        ));
    }
    if wired && !bound.is_empty() {
        out.push(format!(" ct original ip saddr {}", addresses(&bound)));
    }
    out
}

/// Clients' addresses as `nft list ruleset` prints a match on them: one bare,
/// several as a set in ascending order -- by number, which is how nftables
/// orders them, and not as text, which puts .100 before .51.
fn addresses(clients: &[&Client]) -> String {
    let mut sorted: Vec<&str> = clients
        .iter()
        .map(|client| client.address.value.as_str())
        .collect();
    sorted.sort_by_key(|address| atomos_config::schema::networks::parse_octets(address));
    match sorted.as_slice() {
        [one] => (*one).to_owned(),
        several => format!("{{ {} }}", several.join(", ")),
    }
}

/// The pairs the routes narrowed to a group cross, each with what those
/// routes carry on it together.
fn narrowed_to(config: &Config, group: &Group) -> Vec<(String, String, Carriage)> {
    let mut pairs: Vec<(String, String, Carriage)> = Vec::new();
    for route in &config.firewall.routes {
        if !route
            .client_groups
            .iter()
            .any(|only| only.value == group.name.value)
        {
            continue;
        }
        let carriage = Carriage::of(route);
        let (from, to) = (&route.from.value, &route.to.value);
        match pairs
            .iter_mut()
            .find(|(one, other, _)| one == from && other == to)
        {
            Some((_, _, together)) => together.join(&carriage),
            None => pairs.push((from.clone(), to.clone(), carriage)),
        }
    }
    pairs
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
        let mut carriage = Self {
            every: route.ports.is_empty(),
            tcp: Vec::new(),
            udp: Vec::new(),
        };
        // Level one accepted every port, so each one parses.
        for port in route
            .ports
            .iter()
            .filter_map(|port| parse_port(&port.value))
        {
            let ports = match port.protocol {
                Protocol::Tcp => &mut carriage.tcp,
                Protocol::Udp => &mut carriage.udp,
            };
            once(ports, port.number);
        }
        carriage
    }

    /// Both, as the one that carries everything either carries.
    fn join(&mut self, other: &Self) {
        self.every |= other.every;
        for (mine, theirs) in [(&mut self.tcp, &other.tcp), (&mut self.udp, &other.udp)] {
            for port in theirs {
                once(mine, *port);
            }
        }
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
    for group in &config.firewall.client_groups {
        let name = &group.name.value;
        for client in &group.clients {
            if let Some(rated) = client.rated() {
                for way in Way::BOTH {
                    declare(
                        client_limit(name, &client.address.value, way),
                        rated.way(way),
                    );
                }
            }
        }
        if let Some(rated) = group.rated() {
            for way in Way::BOTH {
                declare(group_limit(name, way), rated.way(way));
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

/// What may cross between networks, as the forward chain says it.
///
/// Every route is a **permission** and nothing here denies (§11b, and the
/// schema's own argument): an entry naming `groups` or `ports` permits less than
/// one that does not, and cannot permit more. So there is no precedence to get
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
            for source in sources(config, route, from.wired) {
                for carried in Carriage::of(route).sent() {
                    let _ = writeln!(
                        out,
                        "\t\tiifname \"{}\" oifname \"{}\"{source} {carried} accept",
                        from.name, to.name
                    );
                }
            }
        }
    }

    // Each link between sites (Q-274): what this end's networks send to the
    // other site's, and what the other site's send to them -- by address,
    // as the tunnel lets in nothing else from the other end.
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

    // A network's clients reach each other through this machine where the
    // network says they do (Q-199) -- WireGuard's peers among them, on the
    // network's own interface or beside its wire (Q-017). Isolated, nothing
    // passes from one to another: what a wire's switch carries between them
    // never comes here.
    for network in &config.networks {
        if network.role.value != Role::Provider
            || network.isolation_or_default() == Isolation::Clients
        {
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

/// What a route matches on the way in: nothing, when it names no group, and
/// one clause per set otherwise.
///
/// A group that named both loose and hardware-bound clients is two sets and so
/// two clauses, because one rule cannot match both shapes — and two accepts
/// permit exactly what the one would have, minus what the binding refuses.
fn sources(config: &Config, route: &Route, wired: bool) -> Vec<String> {
    if route.client_groups.is_empty() {
        // The whole source network, which is what naming no group means.
        return vec![String::new()];
    }
    groups_of(config, route)
        .into_iter()
        .flat_map(|group| sent_by(group, wired))
        .collect()
}

/// The groups a route names, in the order it named them.
fn groups_of<'a>(config: &'a Config, route: &Route) -> Vec<&'a Group> {
    route
        .client_groups
        .iter()
        .filter_map(|named| {
            config
                .firewall
                .client_groups
                .iter()
                .find(|group| group.name.value == named.value)
        })
        .collect()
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

    let outward: Vec<&str> = config
        .networks
        .iter()
        .filter(|network| network.reaches_internet().is_some())
        .filter(|network| {
            config
                .firewall
                .routes
                .iter()
                .any(|route| route.to.value == network.name.value)
        })
        .map(|network| network.name.value.as_str())
        .collect();

    if outward.is_empty() {
        return out;
    }

    let _ = writeln!(out, "\n\tchain translation {{");
    let _ = writeln!(
        out,
        "\t\ttype nat hook postrouting priority srcnat; policy accept;\n"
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
    //! template and the context disagree, and ports two routes carry alike.

    use super::{BASELINE, Carriage, SLOTS, ruleset};

    #[test]
    fn the_ssh_rule_says_the_rate_and_burst_its_numbers_are() {
        assert_eq!(
            super::SSH_RATE,
            format!(
                "{}/minute burst {} packets",
                super::SSH_PER_MINUTE,
                super::SSH_BURST
            )
        );
    }

    #[test]
    fn routes_carried_together_carry_each_port_once_in_the_order_first_named() {
        let mut together = Carriage {
            every: false,
            tcp: vec![443, 80],
            udp: Vec::new(),
        };
        together.join(&Carriage {
            every: false,
            tcp: vec![80, 8080],
            udp: vec![53],
        });
        assert_eq!(
            together,
            Carriage {
                every: false,
                tcp: vec![443, 80, 8080],
                udp: vec![53],
            }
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
}
