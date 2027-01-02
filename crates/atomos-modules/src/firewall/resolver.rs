// SPDX-License-Identifier: Apache-2.0

//! The resolver's wall (block routerplainwall, roadmap M4.215), as parts of
//! the ruleset's value: the rules of the output chain that hold what
//! Unbound's own account asks in the clear to the servers its configuration
//! names for it, and the counter of what they drop.

use atomos_config::filtering;
use atomos_config::schema::Config;
use atomos_modulekit::module::Error;
use atomos_ruleset::rules::make::{self, ACCEPT, DROP};
use atomos_ruleset::rules::{Counter, Field, Interval, Per, Rate, Rule, Term};

use super::interface_names;

/// The resolver's way out in the clear, held to the servers its
/// configuration names for it ([`filtering::walled`]): the counter the
/// table declares, and the output chain's rules.
#[derive(Debug, PartialEq, Eq, Default)]
pub(super) struct Walled {
    /// The output chain's rules.
    pub(super) rules: Vec<Rule>,
    /// The counter of what is dropped ([`filtering::ASKED_IN_THE_CLEAR`]).
    pub(super) counted: Vec<Counter>,
}

/// The servers of `named` of one family, IPv6's where `six`, as their
/// intervals.
///
/// # Errors
///
/// [`Error::Unsupported`] for one that is no address, which the
/// configuration's reading lets through to no machine.
fn servers(named: &[String], six: bool) -> Result<Vec<Interval>, Error> {
    named
        .iter()
        .filter(|address| address.contains(':') == six)
        .map(|address| {
            let read = if six {
                make::ipv6(address)
            } else {
                make::ipv4(address)
            };
            read.ok_or_else(|| Error::Unsupported {
                module: super::ID,
                problem: format!(
                    "the resolver's server {address}, named in the clear, is no address"
                ),
            })
        })
        .collect()
}

/// The resolver's way out in the clear (block routerplainwall, roadmap
/// M4.215): what Unbound's own account sends to port 53, over UDP or TCP,
/// out by an interface of a way out, goes to the servers its configuration
/// names for it in the clear -- those of `dns.upstream` where
/// `dns.tls_name: none` says so, never the project's, which it asks over
/// TLS alone (roadmap M5.132) -- and to nobody else: anything else is said
/// in the kernel's log with the resolver's unit's name, ten a second at
/// most, counted and dropped. A second wall behind the resolver's
/// configuration, whose holes beneath its zones of a policy's sent names to
/// the root's servers in the clear (rootleak, 2026-12-26). By the account,
/// which the loader makes its number from the image's account database:
/// what any other program sends, and what stays inside the house, is not
/// held. Nothing where the machine runs no resolver of its own or has no
/// way out.
///
/// # Errors
///
/// [`Error::Unsupported`] for a server named in the clear whose address is
/// none, which the configuration's reading lets through to no machine.
pub(super) fn walled(config: &Config) -> Result<Walled, Error> {
    let Some(walled) = filtering::walled(config) else {
        return Ok(Walled::default());
    };
    let ways_out = interface_names(config, &walled.ways_out);
    let by_the_resolver = || -> Vec<Term> {
        vec![
            make::names(Field::SocketUser, &[filtering::RESOLVER_ACCOUNT]),
            make::names(Field::OutputInterface, &ways_out),
        ]
    };
    let to_port_53 = || -> [Term; 2] {
        [
            make::tcp_or_udp(),
            make::port(Field::TransportDestinationPort, 53),
        ]
    };
    let mut rules = Vec::new();
    for (field, six) in [
        (Field::Ipv4Destination, false),
        (Field::Ipv6Destination, true),
    ] {
        let named = servers(&walled.named, six)?;
        if !named.is_empty() {
            let mut terms = by_the_resolver();
            terms.push(make::is(field, &named));
            terms.extend(to_port_53());
            terms.push(ACCEPT);
            rules.push(Rule::of(terms));
        }
    }
    let mut said = by_the_resolver();
    said.extend(to_port_53());
    said.push(make::limit(Rate::within(10, Per::Second).burst(20)));
    said.push(make::log(filtering::IN_THE_CLEAR_SAID));
    rules.push(Rule::of(said));
    let mut dropped = by_the_resolver();
    dropped.extend(to_port_53());
    dropped.extend([make::counter(filtering::ASKED_IN_THE_CLEAR), DROP]);
    rules.push(Rule::of(dropped));
    if let Some(first) = rules.first_mut() {
        first.heading = Some(
            "The resolver's questions to port 53 beyond the house: to the servers\n\
             its configuration names for it in the clear, and to nobody else --\n\
             anything else said, ten a second at most, counted and dropped."
                .to_owned(),
        );
    }
    Ok(Walled {
        rules,
        counted: vec![Counter {
            name: filtering::ASKED_IN_THE_CLEAR.to_owned(),
            line: 0,
            comment: Some(
                "What the resolver would have asked in the clear of a server its\n\
                 configuration does not name."
                    .to_owned(),
            ),
        }],
    })
}

#[cfg(test)]
mod tests {
    use super::servers;

    /// Verifies: REQ-FIREWALL-206. Technique: partition -- servers of each
    /// family, and a word of no address. Oracle: specification (each
    /// family's rule holds its own; a word of no address is refused, said).
    #[test]
    fn each_family_holds_its_own_servers_and_a_word_of_no_address_is_refused() {
        let named = [
            "9.9.9.9".to_owned(),
            "2620:fe::fe".to_owned(),
            "149.112.112.112".to_owned(),
        ];
        assert_eq!(servers(&named, false).map(|read| read.len()).ok(), Some(2));
        assert_eq!(servers(&named, true).map(|read| read.len()).ok(), Some(1));
        let error = servers(&["not.an.address".to_owned()], false).expect_err("no address");
        let said = atomos_error::said(&error);
        assert!(
            said.contains(
                "the resolver's server not.an.address, named in the clear, is no address"
            ),
            "{said}"
        );
    }
}
