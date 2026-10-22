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
//! | *no ICMP rule* | ICMP from outside is not accepted. What an existing conversation needs — a fragmentation notice — is already covered by `related`, which is why this is an absence rather than a rule |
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

use atomos_config::Config;
use atomos_config::schema::firewall::{
    AT_ONCE, CONCURRENT, CONNECTION_TABLE, Connections, PER_SECOND,
};
use atomos_config::schema::{
    Client, Clients, Group, Protocol as SchemaProtocol, Rated, Role, Route, Runs, Way, bound_set,
    client_limit, group_limit, group_set, nft_named_limit, parse_port, route_limit,
};
use atomos_modulekit::{Build, Error, Generated, Module, Step};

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

/// TCP or UDP, and nothing else.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Protocol {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

impl Protocol {
    fn directive(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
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
\t\t# Nothing else. ICMP from outside is not accepted, and what an
\t\t# existing conversation needs is already covered above.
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
    for group in &config.firewall.groups {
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
        if connections.value.per_second.is_some() {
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
            .groups
            .iter()
            .filter_map(|group| Some((group, part(&group.connections.as_ref()?.value)?)))
            .collect()
    };
    let concurrent = raised(|connections| connections.concurrent.as_ref().map(|n| n.value));
    let per_second = raised(|connections| connections.per_second.as_ref().map(|n| n.value));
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
        held.sort_by(|a, b| a.ip.value.cmp(&b.ip.value));
        held.dedup_by(|a, b| a.ip.value == b.ip.value);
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

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        // One step, always, whatever the configuration says. There is no
        // field here and no way to ask for no firewall: a machine without one
        // is not a machine this project builds. Nor is it declared anywhere:
        // the step is made of the routes, the services and the networks
        // together, and no one line asked for it.
        let openings = openings(config);
        let crossings = config.firewall.routes.len();
        let forwarded = forwards(config).len();
        let mut summary = match (openings.len(), crossings) {
            (0, 0) if forwarded == 0 => "Configure firewall (nftables): deny everything".to_owned(),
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
        if forwarded > 0 {
            let _ = write!(summary, ", {}", counted(forwarded, "forwarded port"));
        }

        Ok(vec![
            apt::installing(Step::new(ID, summary), [PACKAGE])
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

        apt::install(
            build,
            &Request {
                packages: vec![PACKAGE.to_owned()],
            },
        )?;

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
        problem: format!("the ruleset could not be rendered: {source}"),
    })
}

/// What this machine serves on a network it runs.
///
/// Nothing in the configuration asked for these: they are what "this machine
/// serves that network" means, and a served network whose clients cannot reach
/// the server is a network that was configured and does not work. DHCP is the
/// one that needs more than the role — a pool to hand out — and a port opened
/// where nothing hands anything out is an opening nobody asked for.
fn served(config: &Config) -> Vec<Opening> {
    let mut out = Vec::new();
    for network in &config.networks {
        if network.role.value != Role::Provider {
            continue;
        }
        let name = &network.name.value;
        let hands_out_addresses = network.dhcp.is_some();
        for (protocol, port, because, service, flood) in [
            (
                Protocol::Udp,
                53,
                "the resolver this machine runs",
                "dns",
                (Who::Address, DNS_RATE, "queries from one client"),
            ),
            (
                Protocol::Tcp,
                53,
                "the same, for an answer too long for one packet",
                "dns_tcp",
                (Who::Address, DNS_RATE, "the same, over TCP"),
            ),
            (
                Protocol::Udp,
                67,
                "the addresses this machine hands out",
                "dhcp",
                (
                    Who::Hardware,
                    DHCP_RATE,
                    "requests from one piece of hardware, which is what a client has \
                     before it has an address",
                ),
            ),
            (
                Protocol::Udp,
                123,
                "the clock this machine keeps",
                "ntp",
                (
                    Who::Address,
                    NTP_RATE,
                    "questions about the time from one client",
                ),
            ),
        ] {
            if service == "dhcp" && !hands_out_addresses {
                continue;
            }
            let (by, rate, why) = flood;
            out.push(Opening {
                from: name.clone(),
                protocol,
                port,
                because: because.to_owned(),
                flood: Flood {
                    // Named like every set the ruleset declares: see
                    // `group_set`.
                    set: format!("served.{service}.{name}"),
                    by,
                    rate,
                    // By the protocol, as everywhere: a question over TCP is
                    // a handshake and several packets, and counting them all
                    // would hold a client to a fraction of the rate.
                    counting: match protocol {
                        Protocol::Tcp => Counting::NewConnection,
                        Protocol::Udp => Counting::EveryPacket,
                    },
                    because: why,
                },
            });
        }
    }
    out
}

/// The sites' openings (Q-161): 443, and 80 to be redirected there, once on
/// each network a site may be reached from; and the challenge of a
/// certificate every browser trusts.
fn sites(config: &Config) -> Vec<Opening> {
    let mut out = Vec::new();
    // The sites (Q-161): 443, and 80 to be redirected there, once on each
    // network any site may be reached from -- the public one where the
    // exposure block names a site -- however many sites that is: Caddy keeps
    // each to its own networks by its clients' addresses.
    for network in config.sited() {
        for (port, because) in [
            (443, "the sites, through Caddy"),
            (80, "the sites' redirect to 443"),
        ] {
            out.push(Opening {
                from: network.to_owned(),
                protocol: Protocol::Tcp,
                port,
                because: because.to_owned(),
                flood: Flood {
                    set: format!("sites.{port}.{network}"),
                    by: Who::Address,
                    rate: SERVICE_RATE,
                    counting: Counting::NewConnection,
                    because: "connections from one client",
                },
            });
        }
    }

    // The challenge of a certificate every browser trusts (Q-202, §11d):
    // Let's Encrypt asks for it on 80, from the internet, whether the
    // internet reaches the site or not -- unless 80 is open there for a site
    // already.
    if let Some(public) = config.public_network().filter(|public| {
        config.served().iter().any(|served| {
            served.site() && served.certificate() == atomos_config::schema::Certificate::Public
        }) && !config.sited().contains(&public.name.value.as_str())
    }) {
        let network = &public.name.value;
        out.push(Opening {
            from: network.clone(),
            protocol: Protocol::Tcp,
            port: 80,
            because: "the challenge of a certificate every browser trusts, which Let's \
                      Encrypt asks from the internet"
                .to_owned(),
            flood: Flood {
                set: format!("acme.80.{network}"),
                by: Who::Address,
                rate: SERVICE_RATE,
                counting: Counting::NewConnection,
                because: "connections from one client",
            },
        });
    }
    out
}

/// Everything the configuration asks to be reachable, and nothing else.
///
/// Derived here rather than declared by each module, because a ruleset is one
/// file and one file has one writer (§11c). What each opening is *for* travels
/// with it, and so does how much of it one client may have, so the rule in the
/// image says why it exists and the one above it says how much.
fn openings(config: &Config) -> Vec<Opening> {
    let mut out = served(config);

    // What the operator asked to be reachable. A service says from where, and
    // a service that says nowhere is reachable from nowhere -- which is the
    // default and needs no rule.
    for service in &config.apps {
        let Some(port) = &service.port else {
            continue;
        };
        // A site's own port is the loopback's: Caddy answers for it, below.
        if service.site() {
            continue;
        }
        // The networks it names, and the public one where the exposure block
        // names it (Q-132).
        for network in config.reaching(&service.served()) {
            out.push(Opening {
                from: network.to_owned(),
                protocol: Protocol::Tcp,
                port: port.value,
                because: format!("the {} service", service.name.value),
                flood: Flood {
                    set: format!("service.{}.{network}", service.name.value),
                    by: Who::Address,
                    rate: SERVICE_RATE,
                    counting: Counting::NewConnection,
                    because: "connections from one client",
                },
            });
        }
    }

    out.extend(sites(config));

    if let Some(ssh) = &config.ssh {
        for network in &ssh.reachable_from.value {
            out.push(Opening {
                from: network.value.clone(),
                protocol: Protocol::Tcp,
                port: SSH_PORT,
                because: "ssh, which this file asked for".to_owned(),
                flood: Flood {
                    set: format!("ssh.{}", network.value),
                    by: Who::Address,
                    rate: SSH_RATE,
                    counting: Counting::NewConnection,
                    because: "attempts from one client",
                },
            });
        }
    }

    // Each WireGuard access, from the public network and nowhere else: its
    // port is what the outside reaches it on (Q-132). The ceiling counts the
    // flows a peer starts, never what they carry.
    if let Some(public) = config
        .networks
        .iter()
        .find(|network| network.marked_public().is_some())
    {
        for access in &config.wireguard {
            out.push(Opening {
                from: public.name.value.clone(),
                protocol: Protocol::Udp,
                port: access.port_or_default(),
                because: format!("WireGuard into {}", access.network.value),
                flood: Flood {
                    set: format!("wireguard.{}", access.network.value),
                    by: Who::Address,
                    rate: WIREGUARD_RATE,
                    counting: Counting::NewConnection,
                    because: "flows started from one address",
                },
            });
        }
    }

    // Sorted, so that two configurations asking for the same thing produce the
    // same ruleset and the same cache key (§13).
    out.sort();
    out.dedup();
    out
}

/// The port SSH answers on. Not configurable: a non-standard port is
/// obscurity, and the firewall already decides who may reach it.
const SSH_PORT: u16 = 22;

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

/// How often one client may start an SSH connection.
///
/// A person makes one, or a few if they are careless with a terminal. Thirty a
/// minute leaves that untouched and makes a password-guessing run — which
/// cannot succeed here anyway, since there are no passwords — pointless as well
/// as slow.
const SSH_RATE: &str = "30/minute";

/// How often one address may start a `WireGuard` flow.
///
/// A peer starts one when it comes up, again when its address or its port
/// changes -- a phone moving between networks, a NAT that forgot it -- and
/// again after lying idle longer than the kernel remembers the flow. Its
/// handshakes, and everything its tunnel carries, ride the flow it started,
/// which nothing here counts. Thirty a minute leaves room for several peers
/// behind one address -- an office's NAT -- coming up together.
const WIREGUARD_RATE: &str = "30/minute";

/// How often one client may open a connection to a service the operator
/// declared.
///
/// This project does not know what the service is, so the number is the one
/// that cannot plausibly be reached by using it: three hundred new connections
/// a second from one address is not a client, it is a test. It counts
/// connections rather than packets precisely because the traffic *inside* a
/// connection is the operator's business and not something to cap by guess.
/// A browser opens several at once, which the burst lets through.
const SERVICE_RATE: &str = "300/second burst 50 packets";

/// A count and what it counts, as a person says it: `1 opening`, `6 openings`.
fn counted(count: usize, what: &str) -> String {
    if count == 1 {
        format!("1 {what}")
    } else {
        format!("{count} {what}s")
    }
}

/// The openings as they appear in the ruleset.
fn written(config: &Config, openings: &[Opening]) -> String {
    let mut out = String::new();
    let mut network = "";

    for opening in openings {
        if opening.from != network {
            network = &opening.from;
            let _ = writeln!(
                out,
                "\n\t\t# What may be reached from {network}, and nothing else."
            );
        }
        for device in reached_over(config, opening) {
            let _ = writeln!(
                out,
                "\t\tiifname \"{device}\" {} dport {} accept\t# {}",
                opening.protocol.directive(),
                opening.port,
                opening.because
            );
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
    let joined: Vec<(&str, String, &str)> = config
        .networks
        .iter()
        .filter_map(|network| {
            let tunnel = config.beside(network)?;
            let address = network.address.value.split('/').next()?;
            Some((network.name.value.as_str(), tunnel, address))
        })
        .collect();
    let every = "fib daddr . iif type != { local, broadcast, multicast } drop";
    if joined.is_empty() {
        return format!("\t\t{every}\n");
    }
    let named: Vec<String> = joined
        .iter()
        .flat_map(|(wire, tunnel, _)| [format!("\"{wire}\""), format!("\"{tunnel}\"")])
        .collect();
    let mut out = format!("\t\tiifname != {{ {} }} {every}\n", named.join(", "));
    for (wire, tunnel, address) in joined {
        let _ = writeln!(
            out,
            "\t\t# {wire} and the WireGuard tunnel beside its wire are one network.\n\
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

    for group in &config.firewall.groups {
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
                    .map(|client| client.ip.value.clone())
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
                        format!("{mac} . {}", client.ip.value)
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
    }
    out
}

/// How long a client is remembered after it stops asking.
const IDLE: &str = "10m";

/// The rules that count what arrives, above the state check.
///
/// **Above**, for the reason the forward chain's limits are: below it almost
/// every packet has already been accepted as part of an established
/// conversation — and for a service without connections, conntrack calls the
/// second query of a client that reused its source port "established". A limit
/// there would count the first packet of each conversation and call itself a
/// limit on requests.
fn guards(config: &Config, openings: &[Opening]) -> String {
    let mut out = String::new();
    if openings.is_empty() {
        return out;
    }

    let _ = writeln!(
        out,
        "\n\t\t# How much one client may have of each of these, before what may be\n\
         \t\t# reached at all is decided below. A ceiling one machine can exhaust\n\
         \t\t# would take the service away from everybody else, so each is counted\n\
         \t\t# per client (§12)."
    );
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
                "\t\tiifname \"{device}\" {} dport {}{new} add @{} {{ {key} limit rate over {} }} drop\t# {}",
                opening.protocol.directive(),
                opening.port,
                opening.flood.set,
                opening.flood.rate,
                opening.flood.because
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

    for group in &config.firewall.groups {
        let pairs_of_group = narrowed_to(config, group);
        let name = &group.name.value;
        for client in &group.clients {
            let Some(rate) = &client.rate else { continue };
            let ip = &client.ip.value;
            let (sent, replied) = (
                vec![format!(" ip saddr {ip}")],
                vec![format!(" ct original ip saddr {ip}")],
            );
            for (way, (from, to, carriage)) in held(&rate.value, &pairs_of_group) {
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
        let Some(rate) = &group.rate else { continue };
        for (way, (from, to, carriage)) in held(&rate.value, &pairs_of_group) {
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
        let Some(rate) = &route.rate else { continue };
        let carriage = Carriage::of(route);
        for (from, to) in pairs(config, &route.from.value, &route.to.value) {
            let (sent, replied) = if route.only.is_empty() {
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
                if rate.value.way(way).is_none() {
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
    rate: &Rated,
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
        .map(|client| client.ip.value.as_str())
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
        if !route.only.iter().any(|only| only.value == group.name.value) {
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

/// What a route carries: every TCP and UDP port, or the ports it names by
/// protocol, in the order it names them.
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
                SchemaProtocol::Tcp => &mut carriage.tcp,
                SchemaProtocol::Udp => &mut carriage.udp,
            };
            if !ports.contains(&port.number) {
                ports.push(port.number);
            }
        }
        carriage
    }

    /// Both, as the one that carries everything either carries.
    fn join(&mut self, other: &Self) {
        self.every |= other.every;
        for (mine, theirs) in [(&mut self.tcp, &other.tcp), (&mut self.udp, &other.udp)] {
            for port in theirs {
                if !mine.contains(port) {
                    mine.push(*port);
                }
            }
        }
    }

    /// The protocols and ports in the way out, by the packet's own ports.
    fn sent(&self) -> Vec<String> {
        self.clauses(|protocol, ports| format!("{protocol} dport {{ {ports} }}"))
    }

    /// The same in the way back, by the port the conversation began to.
    fn replied(&self) -> Vec<String> {
        self.clauses(|protocol, ports| {
            format!("meta l4proto {protocol} ct original proto-dst {{ {ports} }}")
        })
    }

    fn clauses(&self, written: impl Fn(&str, &str) -> String) -> Vec<String> {
        if self.every {
            // No ports named means any TCP or UDP port -- and nothing else,
            // which is what "everything else is forbidden in principle" looks
            // like when it is written down rather than assumed.
            return vec!["meta l4proto { tcp, udp }".to_owned()];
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
    let mut declare = |name: String, rate: Option<&str>| {
        if let Some(limit) = rate.and_then(nft_named_limit) {
            declared.push((name, limit));
        }
    };
    for group in &config.firewall.groups {
        let name = &group.name.value;
        for client in &group.clients {
            if let Some(rate) = &client.rate {
                for way in Way::BOTH {
                    declare(
                        client_limit(name, &client.ip.value, way),
                        rate.value.way(way),
                    );
                }
            }
        }
        if let Some(rate) = &group.rate {
            for way in Way::BOTH {
                declare(group_limit(name, way), rate.value.way(way));
            }
        }
    }
    for route in &config.firewall.routes {
        if let Some(rate) = &route.rate {
            for way in Way::BOTH {
                declare(route_limit(route, way), rate.value.way(way));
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
/// schema's own argument): an entry naming `only` or `ports` permits less than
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

    // A port forwarded to a container, and nothing else to it: only what
    // was translated on the way in passes, so the container's address is no
    // way to it from a network that would otherwise route there.
    for forward in forwards(config) {
        let _ = writeln!(
            out,
            "\n\t\t# The {}'s port, forwarded from {}.",
            forward.because, forward.from
        );
        for device in devices(config, &forward.from) {
            let _ = writeln!(
                out,
                "\t\tiifname \"{}\" oifname \"{}\" ip daddr {} tcp dport {} ct status dnat \
                 accept",
                device.name, forward.to, forward.address, forward.port
            );
        }
    }

    // A network's clients reach each other through this machine where the
    // network says they do (Q-199) -- WireGuard's peers among them, on the
    // network's own interface or beside its wire (Q-017). Isolated, nothing
    // passes from one to another: what a wire's switch carries between them
    // never comes here.
    for network in &config.networks {
        if network.role.value != Role::Provider || network.clients_or_default() == Clients::Isolated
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

/// The chain that forwards a container's port to it: what arrives on a
/// network it is reached from, for this machine, on its port. Only TCP, as an
/// app's port is.
fn forwarded(config: &Config) -> String {
    let forwards = forwards(config);
    if forwards.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "\n\tchain forwarded {{\n\t\ttype nat hook prerouting priority dstnat; policy accept;"
    );
    for forward in &forwards {
        let _ = writeln!(
            out,
            "\n\t\t# The {}'s port, reached from {}.",
            forward.because, forward.from
        );
        for device in devices(config, &forward.from) {
            let _ = writeln!(
                out,
                "\t\tiifname \"{}\" fib daddr type local tcp dport {} dnat ip to {}:{}",
                device.name, forward.port, forward.address, forward.port
            );
        }
    }
    let _ = writeln!(out, "\t}}");
    out
}

/// What a route matches on the way in: nothing, when it names no group, and
/// one clause per set otherwise.
///
/// A group that named both loose and hardware-bound clients is two sets and so
/// two clauses, because one rule cannot match both shapes — and two accepts
/// permit exactly what the one would have, minus what the binding refuses.
fn sources(config: &Config, route: &Route, wired: bool) -> Vec<String> {
    if route.only.is_empty() {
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
        .only
        .iter()
        .filter_map(|named| {
            config
                .firewall
                .groups
                .iter()
                .find(|group| group.name.value == named.value)
        })
        .collect()
}

/// A container's or a pod's port opened as it is (`proxied: false`):
/// forwarded to it from each network it is reached from.
struct Forward {
    /// The network it is reached from.
    from: String,
    /// Its port, the same on the machine and in the container.
    port: u16,
    /// The network of containers it is on, by its bridge's name.
    to: String,
    /// Its address there.
    address: String,
    /// What it is, for the comment beside its rules.
    because: String,
}

/// Every port forwarded to a container or a pod (Q-219), in the order they
/// are placed.
fn forwards(config: &Config) -> Vec<Forward> {
    let mut out = Vec::new();
    for place in config.placed() {
        let (Some(port), Some(address)) = (place.served.port, place.address_text()) else {
            continue;
        };
        if place.served.site() {
            continue;
        }
        for from in config.reaching(&place.served) {
            out.push(Forward {
                from: from.to_owned(),
                port: port.value,
                to: place.network.value.clone(),
                address: address.clone(),
                // Placed is a container in no pod, or a pod.
                because: format!(
                    "{} {}",
                    if place.served.runs == Runs::Pod {
                        "pod"
                    } else {
                        "container"
                    },
                    place.served.name.value
                ),
            });
        }
    }
    out
}

/// The address translation a route to the outside needs, and a port
/// forwarded to a container.
///
/// A machine that routes to a network somebody else runs has to translate, and
/// the rule names the interface rather than an address: a public address
/// changes, and a rule that named one would be stale the moment it did
/// (master prompt section 12). A forwarded port is the machine's own address
/// on the network it is reached from -- whatever that address is, by the
/// kernel's own table -- translated to the container's, which is fixed.
fn translation(config: &Config) -> String {
    let mut out = forwarded(config);

    let outward: Vec<&str> = config
        .networks
        .iter()
        .filter(|network| network.marked_public().is_some())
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
    //! The one thing an integration test cannot reach: what happens when the
    //! ruleset template and the context disagree.

    use super::{BASELINE, SLOTS, ruleset};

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
