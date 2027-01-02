// SPDX-License-Identifier: Apache-2.0

//! The resolver's wall (block routerplainwall, roadmap M4.215): the rules of
//! the output chain that hold what Unbound's own account asks in the clear
//! to the servers its configuration names for it, and the counter of what
//! they drop.

use std::fmt::Write as _;

use atomos_config::filtering;
use atomos_config::schema::Config;

use super::interfaces;

/// The resolver's way out in the clear, held to the servers its
/// configuration names for it ([`filtering::walled`]): the counter the
/// table declares, and the output chain's rules.
#[derive(Debug, PartialEq, Eq, Default)]
pub(super) struct Walled {
    /// The counter of what is dropped ([`filtering::ASKED_IN_THE_CLEAR`]).
    pub(super) counted: String,
    /// The output chain's rules.
    pub(super) rules: String,
}

/// The resolver's way out in the clear (`walled` and `walled_counted` in
/// the baseline; block routerplainwall, roadmap M4.215): what Unbound's own
/// account sends to port 53, over UDP or TCP, out by an interface of a way
/// out, goes to the servers its configuration names for it in the clear --
/// those of `dns.upstream` where `dns.tls_name: none` says so, never the
/// project's, which it asks over TLS alone (roadmap M5.132) -- and to
/// nobody else: anything else is said in the
/// kernel's log with the resolver's unit's name, ten a second at most,
/// counted and dropped. A second wall behind the resolver's configuration,
/// whose holes beneath its zones of a policy's sent names to the root's
/// servers in the clear (rootleak, 2026-12-26). By the account, which
/// nftables reads as its number from the image's account database as the
/// ruleset loads: what any other program sends, and what stays inside the
/// house, is not held. Nothing where the machine runs no resolver of its
/// own or has no way out.
pub(super) fn walled(config: &Config) -> Walled {
    let Some(walled) = filtering::walled(config) else {
        return Walled::default();
    };
    let asker = format!(
        "meta skuid \"{}\" oifname {} ",
        filtering::RESOLVER_ACCOUNT,
        interfaces(config, &walled.ways_out)
    );
    let mut rules = String::from(
        "\n\t\t# The resolver's questions to port 53 beyond the house: to the servers\n\
         \t\t# its configuration names for it in the clear, and to nobody else --\n\
         \t\t# anything else said, ten a second at most, counted and dropped.\n",
    );
    for (family, six) in [("ip", false), ("ip6", true)] {
        let named: Vec<&str> = walled
            .named
            .iter()
            .map(String::as_str)
            .filter(|address| address.contains(':') == six)
            .collect();
        if !named.is_empty() {
            let _ = writeln!(
                rules,
                "\t\t{asker}{family} daddr {{ {} }} meta l4proto {{ tcp, udp }} th dport 53 accept",
                named.join(", ")
            );
        }
    }
    let _ = writeln!(
        rules,
        "\t\t{asker}meta l4proto {{ tcp, udp }} th dport 53 limit rate 10/second burst 20 \
         packets log prefix \"{} {}: \" level warn\n\
         \t\t{asker}meta l4proto {{ tcp, udp }} th dport 53 counter name \"{}\" drop",
        filtering::IN_THE_CLEAR_SAID,
        atomos_config::schema::dns::RESOLVER_UNIT,
        filtering::ASKED_IN_THE_CLEAR
    );
    Walled {
        counted: format!(
            "\t# What the resolver would have asked in the clear of a server its\n\
             \t# configuration does not name.\n\
             \tcounter {} {{\n\t}}\n\n",
            filtering::ASKED_IN_THE_CLEAR
        ),
        rules,
    }
}
