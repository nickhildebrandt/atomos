// SPDX-License-Identifier: Apache-2.0

//! Where the clock comes from: the project's servers (Q-150).
//!
//! Which servers a project keeps time from is its choice (decision 0100),
//! written in the project's file wherever a machine of it reaches the
//! internet, and where none does, wherever it names servers of its own:
//!
//! ```yaml
//! time:
//!   servers: [ptbtime1.ptb.de, ptbtime4.ptb.de, sth1.nts.netnod.se, sth2.nts.netnod.se]
//! ```
//!
//! What atomos recommends is [`crate::choices::TIME_SERVERS`]: two servers
//! of PTB's, which keeps Germany's legal time, and two of Netnod's, which
//! keeps Sweden's. Four, two of each, so that a server that lies is
//! outvoted three to one, and an operator whose servers both lie is not
//! believed at all: two against two is no majority, and chrony then sets
//! nothing.
//!
//! Every server is asked over NTS (RFC 8915), which proves with TLS who
//! answers: atomos never keeps its own clock over plain NTP (Q-243), which
//! anybody on the path could answer. The servers' names are not checked for
//! whether they speak NTS: what proves it is the handshake, on the machine,
//! and a claim asks whether the clock follows one that did.

use atomos_yaml::Spanned;
use serde::Deserialize;

use super::at;
use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind};

/// The port a client asks this machine's NTS keys on (RFC 8915's NTS-KE),
/// where it serves NTS.
pub const NTS_KE: u16 = 4460;

/// The unit that hands chrony the hypervisor's clock on a virtual machine
/// (round 16, M5.7), started only where the hypervisor is KVM: what makes
/// [`HYPERVISOR_CLOCK`] once `/dev/ptp_kvm` is there.
pub const HYPERVISOR_CLOCK_UNIT: &str = "atomos-ptp-kvm.service";

/// What chrony reads its reference clock from, where the hypervisor is KVM
/// and its clock is there to read: a link the unit makes, in its runtime
/// directory, to the line the image carries. No file at all anywhere else.
pub const HYPERVISOR_CLOCK: &str = "/run/atomos-ptp-kvm/refclock.conf";

/// What chrony calls that reference clock: the refid it gives the first
/// clock of the PHC driver, which no other line of its file names.
pub const HYPERVISOR_CLOCK_REFID: &str = "PHC0";

/// The names this machine serves NTS under (Q-263), where it runs a network
/// and the instance has a domain -- which the internal CA's certificates are
/// for: its own name under the domain, and under the subdomain of each
/// network it runs that has one, as its resolver answers them. None
/// elsewhere: a machine that runs no network serves no time, and one with no
/// domain has no CA to vouch for it (Q-278), and serves plain NTP alone --
/// as does one whose vault a TPM opens, which the installer that seals it,
/// not built, would have to open before chrony could be given anything.
#[must_use]
pub fn served_names(config: &super::Config) -> Option<Vec<String>> {
    if config
        .vault
        .as_ref()
        .is_some_and(|vault| !vault.value.unlock.value.opens_at_boot())
    {
        return None;
    }
    certified_names(config)
}

/// The names this machine's clock is certified under from the internal CA
/// (Q-263), where it runs a network under the instance's domain -- whether
/// or not its vault opens at boot yet to issue the certificate: the root is
/// the vault's either way, and [`served_names`] says whether NTS is served
/// with it now.
#[must_use]
pub fn certified_names(config: &super::Config) -> Option<Vec<String>> {
    let domain = &config.domain.as_ref()?.value;
    // A member of a pair is asked by the pair's name, which the member that
    // holds the virtual address answers, and by its own.
    let mut hosts = vec![config.served_host()];
    if hosts[0] != config.host_name() {
        hosts.push(config.host_name());
    }
    let mut names = Vec::new();
    for host in hosts {
        for network in &config.networks {
            if network.role.value != super::networks::Role::Provider {
                continue;
            }
            let name = match &network.subdomain {
                Some(subdomain) => format!("{host}.{}.{domain}", subdomain.value),
                None => format!("{host}.{domain}"),
            };
            if !names.contains(&name) {
                names.push(name);
            }
        }
    }
    (!names.is_empty()).then_some(names)
}

/// The clocks of the machines of its project that run the networks this one
/// is on and serve them NTS (Q-243, Q-263): the time servers it asks first,
/// by their names there, each once.
#[must_use]
pub fn routers(config: &super::Config) -> Vec<&str> {
    let mut out: Vec<&str> = Vec::new();
    for clock in config
        .networks
        .iter()
        .filter_map(|network| network.named_by.as_ref()?.clock.as_deref())
    {
        if !out.contains(&clock) {
            out.push(clock);
        }
    }
    out
}

/// The time servers this machine keeps time from, where it has a way to
/// them: for atomos's own, on the internet, a network the internet is behind
/// (Q-330); for those its configuration names, an address on any network it
/// has, and a name through that way out too -- a name is asked of the
/// world's resolvers, which only it reaches. None on a machine with a way to
/// none: a network it joins whose `internet` is none carries no default
/// route.
#[must_use]
pub fn reached(config: &super::Config) -> Option<Vec<&str>> {
    let way_out = config
        .networks
        .iter()
        .any(|network| network.reaches_internet().is_some());
    // The clock of the machine that runs a network it is on, on that
    // network, whatever else it reaches (Q-243).
    let routers = routers(config);
    let others: Vec<&str> = match &config.time {
        None => Vec::new(),
        Some(time) => time
            .value
            .servers
            .iter()
            .map(|server| server.value.as_str())
            .filter(|server| {
                if super::networks::parse_octets(server).is_some() {
                    !config.networks.is_empty()
                } else {
                    way_out
                }
            })
            .collect(),
    };
    let reached: Vec<&str> = routers.into_iter().chain(others).collect();
    (!reached.is_empty()).then_some(reached)
}

/// Whether the machine is built to read its hypervisor's clock: a virtual
/// machine, which chrony reads it on where the hypervisor is KVM (round
/// 16, M5.7) -- which only the machine running finds out.
#[must_use]
pub fn reads_the_hypervisor_clock(config: &super::Config) -> bool {
    config.target.value == super::Target::Vm
}

/// Whether anything can set this machine's clock: a time server it has a
/// way to ([`reached`]), or its hypervisor's clock
/// ([`reads_the_hypervisor_clock`]). Where nothing can, chrony never sets
/// the clock, and a wait for it to is a verdict delayed and never changed:
/// the updater asks chrony once rather than for minutes (decisions 0067,
/// 0078 and 0098), and the claims hold the machine to what it does without
/// a clock -- no version judged by its day, no minimum raised, every push
/// refused. Judged from the configuration, as [`reached`] is: a server a
/// network without the internet answers by a name of its own is taken for
/// none -- such a machine asks chrony once wherever it would have waited,
/// and still judges by a clock chrony set by then -- and a virtual machine
/// on another hypervisor than KVM, which reads no clock of it, for one --
/// such a machine waits as one whose servers do not answer.
#[must_use]
pub fn settable(config: &super::Config) -> bool {
    reads_the_hypervisor_clock(config) || reached(config).is_some()
}

/// The name this machine is asked for NTS under from `network`, one it runs:
/// under the network's subdomain where it has one.
#[must_use]
pub fn served_name(config: &super::Config, network: &super::networks::Network) -> Option<String> {
    let domain = &config.domain.as_ref()?.value;
    let host = config.served_host();
    Some(match &network.subdomain {
        Some(subdomain) => format!("{host}.{}.{domain}", subdomain.value),
        None => format!("{host}.{domain}"),
    })
}

/// The block itself.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Time {
    /// The servers to keep time from: names or IPv4 addresses, one at
    /// least -- an empty list is refused (D1).
    #[serde(default)]
    pub servers: Vec<Spanned<String>>,
}

impl Described for Time {
    const BLOCK: &'static Block = {
        let (servers,) = match None::<&Self> {
            Some(Self { servers }) => (Some(servers),),
            None => (None,),
        };
        &Block {
            name: "Time",
            help: "The block itself.",
            closed: true,
            fields: &[Field::of(
                servers,
                "servers",
                Kind::Choice,
                Absence::Unwritten(
                    "choice-not-written: where a machine of the project reaches the internet; \
                        PTB's and Netnod's, over NTS, are recommended",
                ),
                "The servers to keep time from: names or IPv4 addresses, one at least -- an empty \
                    list is refused (D1).",
            )
            .recommending(crate::choices::recommended_time_servers)],
        }
    };
}

/// Check the block on its own terms.
///
/// # Errors
///
/// The first [`Error::Invalid`] found.
pub(crate) fn validate(path: &str, block: &Spanned<Time>) -> Result<(), Error> {
    let time = &block.value;
    let refuse = |location, found: String, problem: &str, remedy: &str| {
        Err(crate::error::Invalid {
            path: path.to_owned(),
            location,
            field: "time.servers".to_owned(),
            problem: problem.to_owned(),
            expected: "the names or IPv4 addresses of time servers, such as clock.example.net"
                .to_owned(),
            found,
            remedy: remedy.to_owned(),
        }
        .at())
    };
    if time.servers.is_empty() {
        // An empty list has no line of its own, so the error points at the
        // block it is in.
        return refuse(
            at(block),
            "an empty list".to_owned(),
            "no server to keep time from",
            "name at least one: where the machines keep time from is the project's choice, \
             and a machine with no server keeps the time its own clock says",
        );
    }
    for (index, server) in time.servers.iter().enumerate() {
        let name = server.value.as_str();
        if !super::dns_name(name) && super::networks::parse_octets(name).is_none() {
            return refuse(
                at(server),
                format!("{name:?}"),
                "not a name or an IPv4 address a server could have",
                "a name of letters, digits, hyphens and dots, or four numbers: a port is not \
                 written, as NTS says which one the time is asked on",
            );
        }
        if time.servers[..index]
            .iter()
            .any(|earlier| earlier.value.eq_ignore_ascii_case(name))
        {
            return refuse(
                at(server),
                format!("{name:?}, twice"),
                "the same server named twice",
                "name each once: a server counted twice outvotes the others with one answer",
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn what_is_no_server_is_refused_at_its_line() {
        let refused = |source: &str| crate::recommended::on(source, "").expect_err("refused");
        for (source, said) in [
            ("time:\n  servers: []\n", "no server to keep time from"),
            (
                "time:\n  servers: [clock.example.net:4460]\n",
                "a port is not written",
            ),
            (
                "time:\n  servers: [-clock.example.net]\n",
                "not a name or an IPv4 address",
            ),
            (
                "time:\n  servers: [clock.example.net, Clock.Example.Net]\n",
                "the same server named twice",
            ),
            // Plain NTP is no longer a choice (Q-243).
            (
                "time:\n  servers: [clock.example.net]\n  nts: false\n",
                "unknown field",
            ),
        ] {
            let error = refused(source);
            assert!(
                error.to_string().contains(said),
                "{source}: {}",
                atomos_error::said(&error)
            );
        }
        // Where it is wrong, not where the block begins.
        let error = refused("time:\n  servers:\n    - a.example\n    - a.example\n");
        assert!(
            error.to_string().contains(":4:"),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn names_and_addresses_are_servers() {
        let config =
            crate::recommended::on("time:\n  servers: [clock.example.net, 10.0.0.123]\n", "")
                .expect("parses");
        let time = &config.time.expect("written").value;
        assert_eq!(time.servers.len(), 2);
    }

    #[test]
    fn a_clock_two_networks_are_named_by_is_asked_once() {
        // Asked twice, one server would count twice in chrony's vote.
        let mut config = crate::recommended::on(
            "networks:\n  - name: lan\n    internet: none\n  - name: lab\n    internet: none\n  \
             - name: guest\n    internet: none\n",
            "networks:\n  - network: lan\n  - network: lab\n  - network: guest\n",
        )
        .expect("parses");
        let named = |clock: Option<&str>| crate::project::NamedBy {
            resolver: "10.0.0.1".to_owned(),
            entered: crate::error::Location { line: 1, column: 1 },
            also: Vec::new(),
            domain: None,
            clock: clock.map(str::to_owned),
        };
        config.networks[0].named_by = Some(named(Some("gw.example.com")));
        config.networks[1].named_by = Some(named(Some("gw.example.com")));
        config.networks[2].named_by = Some(named(None));
        assert_eq!(super::routers(&config), ["gw.example.com"]);
    }
}
