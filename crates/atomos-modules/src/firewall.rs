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
//! ## It installs what it needs
//!
//! `nftables` is not in anybody's `packages` list and the firewall does not
//! work without it, so this module asks for it (§5a, through
//! [`crate::apt`]). A configuration that never mentions a firewall still gets
//! one, which is what "always on" means.

use std::fmt::Write as _;

use atomos_config::Config;
use atomos_config::schema::{
    Client, Group, Protocol as SchemaProtocol, Role, Route, bound_set, group_set, nft_limit,
    nft_named_limit, nft_saddr, parse_port, route_limit,
};
use atomos_modulekit::{Build, Error, Generated, Module, Step};

use crate::apt::{self, Request};
use crate::systemd;
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "firewall";

/// The one file the ruleset lives in.
const RULES: &str = "/etc/nftables.conf";

/// What reads it at boot, which comes with the package.
const UNIT: &str = "nftables.service";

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
/// any of them names an address of *this machine's*: a rule that named a public
/// IP would be stale the moment the address moved, and there would be a window
/// in which it was wrong (master prompt section 12). A client's address is
/// another matter — it is the operator's own, and naming it is the point.
const BASELINE: &str = "\
flush ruleset

table inet atomos {
{{ sets }}{{ named_limits }}\tchain input {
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

\t\t# A packet for an address this machine does not have on the interface
\t\t# it came in on. Linux answers for all its addresses on every
\t\t# interface, so without this a guest could reach the resolver on the
\t\t# private network's address through the guests' interface -- past every
\t\t# opening below, which is written by interface. Broadcast stays, because
\t\t# that is how a client without an address asks for one.
\t\tfib daddr . iif type != { local, broadcast, multicast } drop

\t\t# Nothing else. ICMP from outside is not accepted, and what an
\t\t# existing conversation needs is already covered above.
{{ openings }}\t}

\tchain forward {
\t\ttype filter hook forward priority filter; policy drop;
{{ limits }}
\t\tct state established,related accept
\t\tct state invalid drop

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
    "limits",
    "forwarding",
    "translation",
];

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
            apt::installing(Step::new(ID, summary), [PACKAGE])
                .with("openings", written(&openings))
                .with("guards", guards(&openings))
                .with("sets", sets(config, &openings))
                .with("named_limits", named_limits(config))
                .with("limits", limits(config))
                .with("forwarding", forwarding(config))
                .with("translation", translation(config)),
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

        // The unit is the package's; whether it starts is ours.
        systemd::enable(build.image, UNIT, "multi-user.target")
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
    for service in &config.services {
        let Some(port) = &service.port else {
            continue;
        };
        for network in &service.reachable_from {
            out.push(Opening {
                from: network.value.clone(),
                protocol: Protocol::Tcp,
                port: port.value,
                because: format!("the {} service", service.name.value),
                flood: Flood {
                    set: format!("service.{}.{}", service.name.value, network.value),
                    by: Who::Address,
                    rate: SERVICE_RATE,
                    counting: Counting::NewConnection,
                    because: "connections from one client",
                },
            });
        }
    }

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
fn written(openings: &[Opening]) -> String {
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
        let _ = writeln!(
            out,
            "\t\tiifname \"{}\" {} dport {} accept\t# {}",
            opening.from,
            opening.protocol.directive(),
            opening.port,
            opening.because
        );
    }
    out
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
fn guards(openings: &[Opening]) -> String {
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
        let _ = writeln!(
            out,
            "\t\tiifname \"{}\" {} dport {}{new} add @{} {{ {key} limit rate over {} }} drop\t# {}",
            opening.from,
            opening.protocol.directive(),
            opening.port,
            opening.flood.set,
            opening.flood.rate,
            opening.flood.because
        );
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
/// The three levels — client, group, route — are three rules, in that order,
/// each counting on its own. Nothing is summed, so the strictest bites first
/// and none of them widens anything: a limit can only ever drop (§11b).
///
/// A rate counts **packets**, which is what nftables counts and what
/// `<count>/<window>` says without a unit
/// ([Q-036](../../../docs/QUESTIONS.md)).
fn limits(config: &Config) -> String {
    let mut out = String::new();

    for route in &config.firewall.routes {
        let from = &route.from.value;
        for group in groups_of(config, route) {
            for client in &group.clients {
                let Some(limit) = client.rate.as_ref().and_then(|rate| nft_limit(&rate.value))
                else {
                    continue;
                };
                let _ = writeln!(
                    out,
                    "\t\tiifname \"{from}\" ip saddr {} {limit} drop\t# one client in {}",
                    client.ip.value, group.name.value
                );
            }
            let Some(limit) = group.rate.as_ref().and_then(|rate| nft_limit(&rate.value)) else {
                continue;
            };
            let _ = writeln!(
                out,
                "\t\tiifname \"{from}\" {} {limit} drop\t# {} together",
                nft_saddr(group.clients.iter().map(|client| client.ip.value.as_str())),
                group.name.value
            );
        }

        // What the entry permits, counted together: each of its rules -- a
        // TCP and a UDP one, a loose and a bound set -- goes through the one
        // named limit, so one ceiling stays one (Q-095). Not the pair's
        // traffic as a whole: a rate on the web for everyone does not slow
        // the administrators' SSH beside it.
        if route.rate.is_some() {
            let name = route_limit(route);
            for source in sources(config, route) {
                for carried in carried(route) {
                    let _ = writeln!(
                        out,
                        "\t\tiifname \"{from}\" oifname \"{}\"{source} {carried} limit name \
                         \"{name}\" drop\t# what this entry permits",
                        route.to.value
                    );
                }
            }
        }
    }

    if out.is_empty() {
        return out;
    }
    format!(
        "\n\t\t# How much crosses, before what crosses: above the state check, so\n\
         \t\t# that a limit counts every packet rather than the first of each\n\
         \t\t# conversation. Each counts on its own; the strictest bites first.\n{out}"
    )
}

/// The named limits the route entries' rates are, declared once in the table
/// and used by every rule of their entry.
fn named_limits(config: &Config) -> String {
    let mut out = String::new();
    for route in &config.firewall.routes {
        let Some(rate) = route
            .rate
            .as_ref()
            .and_then(|rate| nft_named_limit(&rate.value))
        else {
            continue;
        };
        let _ = writeln!(out, "\tlimit {} {{\n\t\t{rate}\n\t}}\n", route_limit(route));
    }
    out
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

        for source in sources(config, route) {
            for carried in carried(route) {
                let _ = writeln!(
                    out,
                    "\t\tiifname \"{from}\" oifname \"{to}\"{source} {carried} accept"
                );
            }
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
fn sources(config: &Config, route: &Route) -> Vec<String> {
    if route.only.is_empty() {
        // The whole source network, which is what naming no group means.
        return vec![String::new()];
    }

    let mut out = Vec::new();
    for group in groups_of(config, route) {
        let (loose, bound) = split(group);
        let name = &group.name.value;
        if !loose.is_empty() {
            out.push(format!(" ip saddr @{}", group_set(name)));
        }
        if !bound.is_empty() {
            out.push(format!(" ether saddr . ip saddr @{}", bound_set(name)));
        }
    }
    out
}

/// What a route carries: the ports it named, by protocol, or everything TCP
/// and UDP when it named none.
fn carried(route: &Route) -> Vec<String> {
    // Level one accepted every port, so each one parses.
    let mut tcp = Vec::new();
    let mut udp = Vec::new();
    for parsed in route
        .ports
        .iter()
        .filter_map(|port| parse_port(&port.value))
    {
        match parsed.protocol {
            SchemaProtocol::Tcp => tcp.push(parsed.number),
            SchemaProtocol::Udp => udp.push(parsed.number),
        }
    }

    let mut out = Vec::new();
    for (protocol, ports) in [("tcp", tcp), ("udp", udp)] {
        if ports.is_empty() {
            continue;
        }
        out.push(format!(
            "{protocol} dport {{ {} }}",
            ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if out.is_empty() {
        // No ports named means any TCP or UDP port -- and nothing else, which
        // is what "everything else is forbidden in principle" looks like when
        // it is written down rather than assumed.
        out.push("meta l4proto { tcp, udp }".to_owned());
    }
    out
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

/// The address translation a route to the outside needs.
///
/// A machine that routes to a network somebody else runs has to translate, and
/// the rule names the interface rather than an address: a public address
/// changes, and a rule that named one would be stale the moment it did
/// (master prompt section 12).
fn translation(config: &Config) -> String {
    let mut out = String::new();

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
