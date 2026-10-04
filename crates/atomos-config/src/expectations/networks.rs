// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from `domain` and `networks`.
//!
//! The role is the interesting part. A provider claims it serves the network;
//! a consumer claims it does **not** — and that negative is the one worth
//! having, because a DHCP server answering on somebody else's uplink is a
//! fault that affects their network and is invisible from ours.
//!
//! The WLAN passphrase gets a negative of its own: that the plaintext is
//! nowhere in the image. The configuration cannot hold a secret, and this is
//! the check that the vault reference stayed a reference all the way through.

use super::{Check, Expectation, Level, Origin};
use crate::schema::{Authentication, Config, Network, Role};

/// Everything the network block claims.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();

    if let Some(domain) = &config.domain {
        out.push(Expectation {
            id: "domain:resolves".to_owned(),
            level: Level::Three,
            origin: Origin::declared("domain", domain.defined.line()),
            check: Check::CommandOutputContains {
                argv: vec!["hostname".to_owned(), "--fqdn".to_owned()],
                needle: domain.value.clone(),
            },
        });
    }

    // One claim for the machine: the thing that owns the interfaces is
    // running. Without it every claim below is about a profile nobody read.
    if !config.networks.is_empty() {
        out.push(Expectation {
            id: "networks:backend".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("networks"),
            // `ActiveState=active` rather than `is-active` and "active": the
            // word is inside "inactive", so a stopped unit would pass.
            check: Check::CommandOutputContains {
                argv: vec![
                    "systemctl".to_owned(),
                    "show".to_owned(),
                    "--property=ActiveState".to_owned(),
                    "NetworkManager.service".to_owned(),
                ],
                needle: "ActiveState=active".to_owned(),
            },
        });
    }

    for network in &config.networks {
        out.extend(connection(network));
        out.extend(role_claims(config, network));
        out.extend(vlan(network));
        out.extend(public(network));
        out.extend(wlan(network));
        out.extend(pppoe(network));
    }
    out
}

fn connection(network: &Network) -> Vec<Expectation> {
    let name = &network.name.value;
    let origin = Origin::declared("networks.name", network.name.defined.line());

    vec![
        Expectation {
            id: format!("networks:configured/{name}"),
            level: Level::Two,
            origin,
            check: Check::CommandOutputContains {
                argv: nmcli(&["-t", "-f", "NAME", "connection", "show"]),
                needle: name.clone(),
            },
        },
        Expectation {
            id: format!("networks:address/{name}"),
            level: Level::Three,
            origin: Origin::declared("networks.address", network.address.defined.line()),
            check: Check::CommandOutputContains {
                argv: nmcli(&[
                    "-g",
                    "ipv4.method,ipv4.addresses",
                    "connection",
                    "show",
                    name,
                ]),
                needle: match network.address.value.as_str() {
                    "dhcp" => "auto".to_owned(),
                    "pppoe" => "pppoe".to_owned(),
                    address => address.to_owned(),
                },
            },
        },
    ]
}

/// What the role promises, from the side it promises it.
fn role_claims(config: &Config, network: &Network) -> Vec<Expectation> {
    let name = &network.name.value;
    let origin = Origin::declared("networks.role", network.role.defined.line());
    let interfaces = dnsmasq_interfaces();

    let mut out = match network.role.value {
        Role::Provider => vec![Expectation {
            id: format!("networks:serves_dhcp/{name}"),
            level: Level::Three,
            origin,
            check: Check::CommandOutputContains {
                argv: interfaces,
                needle: name.clone(),
            },
        }],
        // Serving DHCP on a network we only joined breaks somebody else's
        // network, and nothing on ours would notice.
        Role::Consumer => vec![Expectation {
            id: format!("networks:serves_nothing/{name}"),
            level: Level::Three,
            origin,
            check: Check::CommandOutputExcludes {
                argv: interfaces,
                needle: name.clone(),
            },
        }],
    };

    if let Some(dhcp) = &network.dhcp {
        out.push(Expectation {
            id: format!("networks:dhcp_range/{name}"),
            level: Level::Two,
            origin: Origin::declared("networks.dhcp.range", dhcp.range.defined.line()),
            check: Check::CommandOutputContains {
                argv: dnsmasq_config(),
                needle: dhcp.range.value.replace('-', ","),
            },
        });
    }

    // A subdomain without a domain to sit under is rejected by the coherence
    // check, so pairing them here rather than inventing a fallback keeps the
    // claim honest: there is no name to claim without both halves.
    if let (Some(subdomain), Some(domain)) = (&network.subdomain, &config.domain) {
        let fqdn = format!("{}.{}", subdomain.value, domain.value);
        out.push(Expectation {
            id: format!("networks:subdomain/{name}"),
            level: Level::Three,
            origin: Origin::declared("networks.subdomain", subdomain.defined.line()),
            check: Check::CommandOutputContains {
                argv: dnsmasq_config(),
                needle: fqdn,
            },
        });
    }

    out
}

/// What a `PPPoE` session logs in with, and what the machine must not be
/// holding while it does.
fn pppoe(network: &Network) -> Vec<Expectation> {
    let Some(pppoe) = &network.pppoe else {
        return Vec::new();
    };
    let name = &network.name.value;

    vec![
        Expectation {
            id: format!("networks:pppoe_user/{name}"),
            level: Level::Two,
            origin: Origin::declared("networks.pppoe.username", pppoe.username.defined.line()),
            check: Check::CommandOutputContains {
                argv: nmcli(&["-g", "pppoe.username", "connection", "show", name]),
                needle: pppoe.username.value.clone(),
            },
        },
        // The negative that matters, and the one the vault exists for: the
        // password is asked for when it is needed rather than kept in the
        // profile. `1` is NetworkManager's flag for a secret an agent owns --
        // anything else means the image is carrying it.
        Expectation {
            id: format!("networks:pppoe_secret_not_in_image/{name}"),
            level: Level::Two,
            origin: Origin::declared("networks.pppoe.password", pppoe.password.defined.line()),
            check: Check::CommandOutputContains {
                argv: nmcli(&["-g", "pppoe.password-flags", "connection", "show", name]),
                needle: "1".to_owned(),
            },
        },
        // What was agreed about how to prove it. Absent means negotiate, which
        // is three noes: nothing is refused and the stronger method wins
        // because the other end offers it.
        Expectation {
            id: format!("networks:pppoe_authentication/{name}"),
            level: Level::Two,
            origin: match &pppoe.authentication {
                Some(method) => {
                    Origin::declared("networks.pppoe.authentication", method.defined.line())
                }
                None => Origin::defaulted("networks.pppoe.authentication"),
            },
            check: Check::CommandOutputContains {
                argv: nmcli(&[
                    "-g",
                    "ppp.refuse-pap,ppp.refuse-chap,ppp.refuse-mschapv2",
                    "connection",
                    "show",
                    name,
                ]),
                needle: refusals(pppoe.authentication.as_ref().map(|m| m.value)),
            },
        },
    ]
}

/// What a chosen method means in the negative: everything else is refused.
///
/// Nothing chosen refuses nothing, which is what negotiating is.
fn refusals(method: Option<Authentication>) -> String {
    let refused = |this: Authentication| match method {
        None => "no",
        Some(chosen) if chosen == this => "no",
        Some(_) => "yes",
    };
    format!(
        "{}:{}:{}",
        refused(Authentication::Pap),
        refused(Authentication::Chap),
        refused(Authentication::MsChapV2)
    )
}

fn vlan(network: &Network) -> Vec<Expectation> {
    let Some(vlan) = &network.vlan else {
        return Vec::new();
    };
    vec![Expectation {
        id: format!("networks:vlan/{}", network.name.value),
        level: Level::Three,
        origin: Origin::declared("networks.vlan", vlan.defined.line()),
        check: Check::CommandOutputContains {
            argv: nmcli(&["-g", "vlan.id", "connection", "show", &network.name.value]),
            needle: vlan.value.to_string(),
        },
    }]
}

/// The public address arrives on exactly one connection, and the claim is
/// that the default route leaves through it.
fn public(network: &Network) -> Vec<Expectation> {
    if !network.public {
        return Vec::new();
    }
    vec![Expectation {
        id: format!("networks:public/{}", network.name.value),
        level: Level::Three,
        origin: Origin::declared("networks.public", network.name.defined.line()),
        check: Check::CommandOutputContains {
            argv: vec![
                "ip".to_owned(),
                "route".to_owned(),
                "show".to_owned(),
                "default".to_owned(),
            ],
            needle: network.name.value.clone(),
        },
    }]
}

fn wlan(network: &Network) -> Vec<Expectation> {
    let Some(wlan) = &network.wlan else {
        return Vec::new();
    };
    vec![
        Expectation {
            id: format!("networks:wlan/{}", network.name.value),
            level: Level::Two,
            origin: Origin::declared("networks.wlan.ssid", wlan.ssid.defined.line()),
            check: Check::CommandOutputContains {
                argv: nmcli(&[
                    "-g",
                    "802-11-wireless.ssid",
                    "connection",
                    "show",
                    &network.name.value,
                ]),
                needle: wlan.ssid.value.clone(),
            },
        },
        // The negative that matters: the passphrase is a reference in the
        // configuration, and the plaintext must not have become a literal
        // anywhere on the way into the image.
        Expectation {
            id: format!("networks:wlan_secret_not_in_image/{}", network.name.value),
            level: Level::Two,
            origin: Origin::declared("networks.wlan.passphrase", wlan.passphrase.defined.line()),
            // The keyfile itself, which is where a secret would be written down:
            // `nmcli` never prints a secret without `--show-secrets`, so asking
            // it for the field could not have failed, whatever the profile held.
            check: Check::CommandOutputExcludes {
                argv: vec![
                    "cat".to_owned(),
                    format!(
                        "/etc/NetworkManager/system-connections/{}.nmconnection",
                        network.name.value
                    ),
                ],
                needle: "psk=".to_owned(),
            },
        },
    ]
}

fn nmcli(args: &[&str]) -> Vec<String> {
    let mut command = vec!["nmcli".to_owned()];
    command.extend(args.iter().map(|a| (*a).to_owned()));
    command
}

fn dnsmasq_interfaces() -> Vec<String> {
    vec![
        "sh".to_owned(),
        "-c".to_owned(),
        "cat /etc/dnsmasq.d/*.conf 2>/dev/null | grep ^interface=".to_owned(),
    ]
}

fn dnsmasq_config() -> Vec<String> {
    vec![
        "sh".to_owned(),
        "-c".to_owned(),
        "cat /etc/dnsmasq.d/*.conf 2>/dev/null".to_owned(),
    ]
}
