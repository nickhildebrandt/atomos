// SPDX-License-Identifier: Apache-2.0

//! Where the clock comes from, for a network with a clock of its own (Q-150).
//!
//! Every machine keeps time, and without this block it keeps it from
//! [`SERVERS`]: two servers of PTB's, which keeps Germany's legal time, and two
//! of Netnod's, which keeps Sweden's, each asked over NTS (RFC 8915), which
//! proves with TLS who answers. Four, two of each, so that a server that lies
//! is outvoted three to one, and an operator whose servers both lie is not
//! believed at all: two against two is no majority, and chrony then sets
//! nothing.
//!
//! ```yaml
//! time:
//!   servers: [clock1.example.net, clock2.example.net]
//! ```
//!
//! `servers` takes their place -- a network whose clock is its own, or that
//! does not reach the internet -- and they too are asked over NTS: atomos
//! never keeps its own clock over plain NTP (Q-243), which anybody on the
//! path could answer. The servers' names are not checked for whether they
//! speak NTS: what proves it is the handshake, on the machine, and a claim
//! asks whether the clock follows one that did.

use serde::Deserialize;
use serde_saphyr::Spanned;

use super::at;
use crate::error::Error;

/// Where every machine keeps time from when `time.servers` is not written:
/// PTB's in Braunschweig and in Berlin, and the two Netnod names for chrony
/// (Q-150). Each speaks NTS on its own name; Netnod's hand over another
/// address of theirs for the time itself, which NTS allows.
pub const SERVERS: [&str; 4] = [
    "ptbtime1.ptb.de",
    "ptbtime4.ptb.de",
    "sth1.nts.netnod.se",
    "sth2.nts.netnod.se",
];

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
    let host = config.hostname_or_default();
    let mut names = Vec::new();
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

/// The name this machine is asked for NTS under from `network`, one it runs:
/// under the network's subdomain where it has one.
#[must_use]
pub fn served_name(config: &super::Config, network: &super::networks::Network) -> Option<String> {
    let domain = &config.domain.as_ref()?.value;
    let host = config.hostname_or_default();
    Some(match &network.subdomain {
        Some(subdomain) => format!("{host}.{}.{domain}", subdomain.value),
        None => format!("{host}.{domain}"),
    })
}

/// The block itself.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Time {
    /// The servers to keep time from, in place of [`SERVERS`]: names or IPv4
    /// addresses. [`SERVERS`] where it is not written -- which is the block
    /// not written, as a block written empty is refused (D1).
    #[serde(default)]
    pub servers: Vec<Spanned<String>>,
}

/// Check the block on its own terms.
///
/// # Errors
///
/// The first [`Error::Invalid`] found.
pub(super) fn validate(path: &str, block: &Spanned<Time>) -> Result<(), Error> {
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
            "name at least one, or leave the block out: without it every machine keeps time \
             from PTB's and Netnod's servers, over NTS",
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
    use super::SERVERS;

    #[test]
    fn the_servers_every_machine_asks_are_two_operators_two_each() {
        // Two of PTB's and two of Netnod's: one that lies is outvoted, and
        // an operator that lies finds no majority.
        for operator in [".ptb.de", ".netnod.se"] {
            assert_eq!(
                SERVERS
                    .iter()
                    .filter(|server| server.ends_with(operator))
                    .count(),
                2,
                "{operator}"
            );
        }
        for server in SERVERS {
            assert!(super::super::dns_name(server), "{server}");
        }
    }

    #[test]
    fn what_is_no_server_is_refused_at_its_line() {
        let refused = |source: &str| {
            crate::project::alone("gw.atomos.yaml", "gw", source).expect_err("refused")
        };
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
                atomos_journal::said(&error)
            );
        }
        // Where it is wrong, not where the block begins.
        let error = refused("time:\n  servers:\n    - a.example\n    - a.example\n");
        assert!(
            error.to_string().contains(":4:"),
            "{}",
            atomos_journal::said(&error)
        );
    }

    #[test]
    fn names_and_addresses_are_servers() {
        let config = crate::project::alone(
            "gw.atomos.yaml",
            "gw",
            "time:\n  servers: [clock.example.net, 10.0.0.123]\n",
        )
        .expect("parses");
        let time = &config.time.expect("written").value;
        assert_eq!(time.servers.len(), 2);
    }

    #[test]
    fn a_clock_two_networks_are_named_by_is_asked_once() {
        // Asked twice, one server would count twice in chrony's vote.
        let mut config = crate::project::on(
            "networks:\n  - name: lan\n    internet: none\n  - name: lab\n    internet: none\n  \
             - name: guest\n    internet: none\n",
            "networks:\n  - network: lan\n  - network: lab\n  - network: guest\n",
        )
        .expect("parses");
        let named = |clock: Option<&str>| crate::project::NamedBy {
            resolver: "10.0.0.1".to_owned(),
            entered: crate::error::Location { line: 1, column: 1 },
            also: Vec::new(),
            clock: clock.map(str::to_owned),
        };
        config.networks[0].named_by = Some(named(Some("gw.example.com")));
        config.networks[1].named_by = Some(named(Some("gw.example.com")));
        config.networks[2].named_by = Some(named(None));
        assert_eq!(super::routers(&config), ["gw.example.com"]);
    }
}
