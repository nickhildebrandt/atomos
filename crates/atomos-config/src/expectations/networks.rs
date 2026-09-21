// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from the `networks` block.
//!
//! The role is the interesting part. A provider claims it serves the network;
//! a participant claims it does **not** — and that negative is the one worth
//! having, because a DHCP server answering on an uplink is a fault that affects
//! somebody else's network and is invisible from ours.

use super::{Check, Expectation, Level, Origin};
use crate::schema::{Network, Role};

/// Two claims per network, plus one per role.
pub(super) fn derive(networks: &[Network]) -> Vec<Expectation> {
    let mut out = Vec::with_capacity(networks.len() * 3);

    for network in networks {
        let name = &network.name.value;
        let origin = Origin::declared("networks.name", network.name.defined.line());

        out.push(Expectation {
            id: format!("networks:configured/{name}"),
            level: Level::Two,
            origin: origin.clone(),
            check: Check::CommandOutputContains {
                argv: vec![
                    "nmcli".to_owned(),
                    "-t".to_owned(),
                    "-f".to_owned(),
                    "NAME".to_owned(),
                    "connection".to_owned(),
                    "show".to_owned(),
                ],
                needle: name.clone(),
            },
        });

        out.push(Expectation {
            id: format!("networks:address/{name}"),
            level: Level::Three,
            origin: Origin::declared("networks.address", network.address.defined.line()),
            check: address_check(network),
        });

        let role_origin = Origin::declared("networks.role", network.role.defined.line());
        match network.role.value {
            Role::Provider => out.push(Expectation {
                id: format!("networks:serves_dhcp/{name}"),
                level: Level::Three,
                origin: role_origin,
                check: Check::CommandOutputContains {
                    argv: dnsmasq_interfaces(),
                    needle: name.clone(),
                },
            }),
            // The negative. Serving DHCP on a network we only participate in
            // breaks somebody else's network, and nothing on ours would notice.
            Role::Participant => out.push(Expectation {
                id: format!("networks:serves_nothing/{name}"),
                level: Level::Three,
                origin: role_origin,
                check: Check::CommandOutputExcludes {
                    argv: dnsmasq_interfaces(),
                    needle: name.clone(),
                },
            }),
        }
    }

    out
}

fn address_check(network: &Network) -> Check {
    let name = &network.name.value;
    let argv = vec![
        "nmcli".to_owned(),
        "-g".to_owned(),
        "ipv4.method,ipv4.addresses".to_owned(),
        "connection".to_owned(),
        "show".to_owned(),
        name.clone(),
    ];
    match network.address.value.as_str() {
        "dhcp" => Check::CommandOutputContains {
            argv,
            needle: "auto".to_owned(),
        },
        "pppoe" => Check::CommandOutputContains {
            argv,
            needle: "pppoe".to_owned(),
        },
        address => Check::CommandOutputContains {
            argv,
            needle: address.to_owned(),
        },
    }
}

fn dnsmasq_interfaces() -> Vec<String> {
    vec![
        "sh".to_owned(),
        "-c".to_owned(),
        "cat /etc/dnsmasq.d/*.conf 2>/dev/null | grep ^interface=".to_owned(),
    ]
}
