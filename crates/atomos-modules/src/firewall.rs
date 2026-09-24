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
//! ## It installs what it needs
//!
//! `nftables` is not in anybody's `packages` list and the firewall does not
//! work without it, so this module asks for it (§5a, through
//! [`crate::apt`]). A configuration that never mentions a firewall still gets
//! one, which is what "always on" means.

use std::fmt::Write as _;

use atomos_config::Config;
use atomos_config::schema::Role;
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
/// One table, three chains, and nothing in them that names an address: a rule
/// that named a public IP would be stale the moment the address moved, and
/// there would be a window in which it was wrong (master prompt section 12).
const BASELINE: &str = "\
flush ruleset

table inet atomos {
\tchain input {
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

\t\tct state established,related accept
\t\tct state invalid drop

\t\t# Between networks, nothing -- until a route in the configuration
\t\t# says otherwise, and then only that route.
\t}

\tchain output {
\t\t# Outbound is allowed. What this machine says is its own business;
\t\t# what reaches it is not.
\t\ttype filter hook output priority filter; policy accept;
\t}
}
";

/// The module.
#[derive(Debug)]
pub struct Firewall;

impl Module for Firewall {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u32 {
        1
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
        let summary = if openings.is_empty() {
            "close everything".to_owned()
        } else {
            format!("close everything but {} opening(s)", openings.len())
        };

        Ok(vec![
            Step::new(ID, summary).with("openings", written(&openings)),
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

        systemfile::install(
            build.image,
            &SystemFile {
                path: RULES.to_owned(),
                contents: BASELINE.replace("{openings}", openings),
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
