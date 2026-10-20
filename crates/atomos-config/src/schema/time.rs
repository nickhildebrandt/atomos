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
//! does not reach the internet -- and they too are asked over NTS. A server
//! that speaks only plain NTP is named with `nts: false` beside the list: the
//! one way to have a clock anybody on the path can set (Q-220), and every
//! build that has it warns ([`crate::warnings::TIME_WITHOUT_NTS`]). The
//! servers' names are not checked for whether they speak NTS: what proves it
//! is the handshake, on the machine, and a claim asks whether the clock
//! follows one that did.

use serde::Deserialize;
use serde_saphyr::Spanned;

use super::at;
use crate::error::ConfigError;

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

/// The block itself.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Time {
    /// The servers to keep time from, in place of [`SERVERS`]: names or IPv4
    /// addresses.
    pub servers: Vec<Spanned<String>>,

    /// `false`: they speak plain NTP, and the build warns. Absent means they
    /// speak NTS, as every server this block may name should.
    #[serde(default)]
    pub nts: Option<Spanned<bool>>,
}

impl Time {
    /// Whether the servers are asked over NTS.
    #[must_use]
    pub fn authenticated(&self) -> bool {
        self.nts.as_ref().is_none_or(|nts| nts.value)
    }
}

/// Check the block on its own terms.
///
/// # Errors
///
/// The first [`ConfigError::Invalid`] found.
pub(super) fn validate(path: &str, block: &Spanned<Time>) -> Result<(), ConfigError> {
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
            crate::parse("t.yaml", source)
                .expect_err("refused")
                .to_string()
        };
        for (source, said) in [
            (
                "name: gw\ntime:\n  servers: []\n",
                "no server to keep time from",
            ),
            (
                "name: gw\ntime:\n  servers: [clock.example.net:4460]\n",
                "a port is not written",
            ),
            (
                "name: gw\ntime:\n  servers: [-clock.example.net]\n",
                "not a name or an IPv4 address",
            ),
            (
                "name: gw\ntime:\n  servers: [clock.example.net, Clock.Example.Net]\n",
                "the same server named twice",
            ),
            ("name: gw\ntime:\n  nts: false\n", "servers"),
        ] {
            let error = refused(source);
            assert!(error.contains(said), "{source}: {error}");
        }
        // Where it is wrong, not where the block begins.
        let error = refused("name: gw\ntime:\n  servers:\n    - a.example\n    - a.example\n");
        assert!(error.contains(":5:"), "{error}");
    }

    #[test]
    fn names_and_addresses_are_servers_and_nts_is_what_they_speak_unless_said() {
        let config = crate::parse(
            "t.yaml",
            "name: gw\ntime:\n  servers: [clock.example.net, 10.0.0.123]\n",
        )
        .expect("parses");
        let time = &config.time.expect("written").value;
        assert!(time.authenticated());
        assert_eq!(time.servers.len(), 2);
        let plain = crate::parse(
            "t.yaml",
            "name: gw\ntime:\n  servers: [10.0.0.123]\n  nts: false\n",
        )
        .expect("parses");
        assert!(!plain.time.expect("written").value.authenticated());
    }
}
