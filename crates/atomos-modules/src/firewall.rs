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
//! ## It installs what it needs
//!
//! `nftables` is not in anybody's `packages` list and the firewall does not
//! work without it, so this module asks for it (§5a, through
//! [`crate::apt`]). A configuration that never mentions a firewall still gets
//! one, which is what "always on" means.

use std::fmt::Write as _;

use atomos_config::Config;
use atomos_config::schema::{Client, Group, Protocol as SchemaProtocol, Role, Route, parse_port};
use atomos_modulekit::{Build, Error, Module, Step};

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
/// The rich face (§5b), and the shape every later opening takes: a service
/// that wants to be reachable says from where, and the reason travels with it
/// into the ruleset.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Opening {
    /// The logical network it may be reached from, which is also the interface
    /// name once the hardware is assigned.
    pub from: String,
    /// `tcp` or `udp`. Nothing else: §12's "everything else is forbidden in
    /// principle" is kept by there being no way to write anything else.
    pub protocol: Protocol,
    /// The port.
    pub port: u16,
    /// Why it is open, in a few words, for whoever reads the ruleset on a
    /// running machine.
    pub because: String,
}

/// TCP or UDP, and nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Protocol {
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
/// One table, three chains, and the sets a route narrows itself to. Nothing in
/// any of them names an address of *this machine's*: a rule that named a public
/// IP would be stale the moment the address moved, and there would be a window
/// in which it was wrong (master prompt section 12). A client's address is
/// another matter — it is the operator's own, and naming it is the point.
const BASELINE: &str = "\
flush ruleset

table inet atomos {
{sets}\tchain input {
\t\ttype filter hook input priority filter; policy drop;

\t\t# A reply to something this machine asked for. nftables has to be
\t\t# told this; systems that do it invisibly are systems where nobody
\t\t# knows it is happening.
\t\tct state established,related accept

\t\t# A packet that belongs to no conversation and says it does.
\t\tct state invalid drop

\t\t# The machine talking to itself, which is most of what a service does.
\t\tiif lo accept

\t\t# Nothing else. ICMP from outside is not accepted, and what an
\t\t# existing conversation needs is already covered above.
{openings}\t}

\tchain forward {
\t\ttype filter hook forward priority filter; policy drop;
{limits}
\t\tct state established,related accept
\t\tct state invalid drop

\t\t# Between networks, nothing -- until a route in the configuration
\t\t# says otherwise, and then only that route.
{forwarding}\t}

\tchain output {
\t\t# Outbound is allowed. What this machine says is its own business;
\t\t# what reaches it is not.
\t\ttype filter hook output priority filter; policy accept;
\t}
{translation}}
";

/// The module.
#[derive(Debug)]
pub struct Firewall;

impl Module for Firewall {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u32 {
        2
    }

    fn after(&self) -> &'static [&'static str] {
        // After the packages the configuration asked for, because this module
        // asks for one of its own and two apt runs in one build should be in
        // an order somebody can predict.
        &[apt::ID, systemd::ID, crate::packages::ID]
    }

    fn steps(&self, config: &Config) -> Result<Vec<Step>, Error> {
        // One step, always, whatever the configuration says. There is no
        // field here and no way to ask for no firewall: a machine without one
        // is not a machine this project builds.
        let openings = openings(config);
        let crossings = config.firewall.routes.len();
        let summary = match (openings.len(), crossings) {
            (0, 0) => "close everything".to_owned(),
            (open, 0) => format!("close everything but {open} opening(s)"),
            (open, across) => {
                format!("close everything but {open} opening(s) and {across} route(s)")
            }
        };

        Ok(vec![
            Step::new(ID, summary)
                .with("openings", written(&openings))
                .with("sets", sets(config))
                .with("limits", limits(config))
                .with("forwarding", forwarding(config))
                .with("translation", translation(config)),
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let Some(openings) = step.inputs.get("openings") else {
            return Err(Error::Unsupported {
                module: ID,
                problem: "a step with no openings in it -- not even none of them, which is what \
                          the planner produces for a machine that opens nothing"
                    .to_owned(),
            });
        };

        apt::install(
            build,
            &Request {
                packages: vec![PACKAGE.to_owned()],
            },
        )?;

        let mut rendered = BASELINE.replace("{openings}", openings);
        for slot in ["sets", "limits", "forwarding", "translation"] {
            rendered = rendered.replace(
                &format!("{{{slot}}}"),
                step.inputs.get(slot).map_or("", String::as_str),
            );
        }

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

/// Everything the configuration asks to be reachable, and nothing else.
///
/// Derived here rather than declared by each module, because a ruleset is one
/// file and one file has one writer (§11c). What each opening is *for* travels
/// with it, so the rule in the image says why it exists.
fn openings(config: &Config) -> Vec<Opening> {
    let mut out = Vec::new();

    // What this machine serves on a network it runs. Nothing in the
    // configuration asked for these: they are what "this machine serves that
    // network" means, and a served network whose clients cannot reach the
    // server is a network that was configured and does not work.
    for network in &config.networks {
        if network.role.value != Role::Provider {
            continue;
        }
        let name = &network.name.value;
        for (protocol, port, because) in [
            (Protocol::Udp, 53, "the resolver this machine runs"),
            (
                Protocol::Tcp,
                53,
                "the same, for an answer too long for one packet",
            ),
            (Protocol::Udp, 67, "the addresses this machine hands out"),
            (Protocol::Udp, 123, "the clock this machine keeps"),
        ] {
            out.push(Opening {
                from: name.clone(),
                protocol,
                port,
                because: because.to_owned(),
            });
        }
    }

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
            });
        }
    }

    if let Some(ssh) = &config.ssh {
        for network in &ssh.reachable_from {
            out.push(Opening {
                from: network.value.clone(),
                protocol: Protocol::Tcp,
                port: SSH_PORT,
                because: "ssh, which this file asked for".to_owned(),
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
/// concatenated type — so the bound clients are a set of their own, `<name>_bound`,
/// and the rest are the plain `<name>`. Splitting them is what makes the
/// binding real: one set of addresses would permit a bound client whatever
/// hardware it came from, which is the thing the `mac` field exists to refuse.
fn sets(config: &Config) -> String {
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
            let _ = writeln!(out, "\tset {name} {{");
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
            let _ = writeln!(out, "\tset {name}_bound {{");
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
                let Some(rate) = &client.rate else { continue };
                let _ = writeln!(
                    out,
                    "\t\tiifname \"{from}\" ip saddr {} limit rate over {} drop\t\
                     # one client in {}",
                    client.ip.value, rate.value, group.name.value
                );
            }
            let Some(rate) = &group.rate else { continue };
            let _ = writeln!(
                out,
                "\t\tiifname \"{from}\" ip saddr {{ {} }} limit rate over {} drop\t\
                 # {} together",
                addresses(group),
                rate.value,
                group.name.value
            );
        }

        if let Some(rate) = &route.rate {
            let _ = writeln!(
                out,
                "\t\tiifname \"{from}\" oifname \"{}\" limit rate over {} drop\t\
                 # {from} to {} as a whole",
                route.to.value, rate.value, route.to.value
            );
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

/// What may cross between networks, as the forward chain says it.
///
/// Every route is a **permission** and nothing here denies (§11b, and the
/// schema's own argument): an entry naming `only` or `ports` permits less than
/// one that does not, and cannot permit more. So there is no precedence to get
/// wrong and nothing to reconcile while debugging.
fn forwarding(config: &Config) -> String {
    let mut out = String::new();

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
            out.push(format!(" ip saddr @{name}"));
        }
        if !bound.is_empty() {
            out.push(format!(" ether saddr . ip saddr @{name}_bound"));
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

/// A group's clients, as an nftables set: what a limit counts together.
///
/// By address, whether or not the client was bound to a piece of hardware: a
/// limit is about how much crosses, and a packet claiming an address it is not
/// entitled to has already been refused by the permission below.
fn addresses(group: &Group) -> String {
    group
        .clients
        .iter()
        .map(|client| client.ip.value.clone())
        .collect::<Vec<_>>()
        .join(", ")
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
        .filter(|network| network.public)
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
