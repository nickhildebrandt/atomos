// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from the `dns` block.
//!
//! Two claims per resolver and one about the machine as a whole. The per-
//! resolver ones are ordinary — the configuration says where to ask, and the
//! running system asks there. The third is the one that matters: **the machine
//! asks nowhere else**. A resolver list that is added to by whatever the
//! network handed out is a machine that talks to a resolver nobody chose, and
//! nothing about it looks wrong.

use super::{Check, Expectation, Level, Origin};
use crate::schema::Dns;

/// Where this machine asks, and where it does not.
pub(super) fn derive(dns: Option<&Dns>) -> Vec<Expectation> {
    let Some(dns) = dns else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(dns.upstream.len() * 2 + 2);

    for resolver in &dns.upstream {
        let address = &resolver.value;
        let origin = Origin::declared("dns.upstream", resolver.defined.line());

        out.push(Expectation {
            id: format!("dns:upstream/{address}"),
            level: Level::One,
            origin: origin.clone(),
            check: Check::FileContains {
                path: "/etc/dnsmasq.d/00-upstream.conf".to_owned(),
                needle: format!("server={address}"),
            },
        });

        // The live half: the resolver was not merely written down, it is one
        // this machine can use. Level four, from the network, because "can
        // this machine reach that resolver" is a question about the machine's
        // own network and not about the one the build ran on.
        out.push(Expectation {
            id: format!("dns:reaches/{address}"),
            level: Level::Four,
            origin,
            check: Check::CommandOutputContains {
                argv: vec![
                    "dig".to_owned(),
                    "+time=3".to_owned(),
                    "+tries=1".to_owned(),
                    "+short".to_owned(),
                    format!("@{address}"),
                    "a.root-servers.net".to_owned(),
                ],
                needle: "198.41.0.4".to_owned(),
            },
        });
    }

    // Asked nowhere else: `no-resolv` is what stops dnsmasq adding whatever
    // /etc/resolv.conf happens to say, which on a machine with a DHCP uplink
    // is a resolver somebody else chose.
    out.push(Expectation {
        id: "dns:asks_nowhere_else".to_owned(),
        level: Level::One,
        // The block as a whole rather than one line of it: what is claimed is
        // that this is the only place the machine's resolvers come from.
        origin: Origin::defaulted("dns"),
        check: Check::FileContains {
            path: "/etc/dnsmasq.d/00-upstream.conf".to_owned(),
            needle: "no-resolv".to_owned(),
        },
    });

    // And the one that catches the whole thing from the other side: a query
    // for a name nobody here serves is answered, which is only true if the
    // forwarding works end to end.
    out.push(Expectation {
        id: "dns:answers_for_the_world".to_owned(),
        level: Level::Four,
        origin: Origin::defaulted("dns.upstream"),
        check: Check::CommandOutputContains {
            argv: vec![
                "dig".to_owned(),
                "+time=3".to_owned(),
                "+tries=1".to_owned(),
                "+short".to_owned(),
                "a.root-servers.net".to_owned(),
            ],
            needle: "198.41.0.4".to_owned(),
        },
    });

    out
}
