// SPDX-License-Identifier: Apache-2.0

//! Kernel hardening, claimed rather than assumed.
//!
//! None of this is configurable — §12 says hardening is the default and not
//! switchable, so there is no field here to derive from. What there is, is a
//! set of promises the project makes about every image, and an unchecked
//! promise is a sentence in a document.
//!
//! One of them does depend on the configuration: **forwarding is on only when
//! this machine runs a network of its own.** A consumer-only machine that
//! forwards is a router nobody asked for, and the negative half of that claim
//! is the one that catches it.

use super::{Check, Expectation, Level, Origin};
use crate::schema::{Config, Role};

/// Settings that hold on every image, whatever it is for.
///
/// `rp_filter` is the strict mode here. It breaks asymmetric routing, which
/// is what `WireGuard` alongside an ordinary network produces — so `WireGuard`
/// interfaces will need the loose mode, and that exception belongs with
/// `WireGuard` rather than as a weakening of this list.
const ALWAYS: &[(&str, &str, &str)] = &[
    ("syncookies", "net.ipv4.tcp_syncookies", "1"),
    ("rp_filter/all", "net.ipv4.conf.all.rp_filter", "1"),
    ("rp_filter/default", "net.ipv4.conf.default.rp_filter", "1"),
    ("arp_filter/all", "net.ipv4.conf.all.arp_filter", "1"),
    (
        "arp_filter/default",
        "net.ipv4.conf.default.arp_filter",
        "1",
    ),
    (
        "redirects/accept",
        "net.ipv4.conf.all.accept_redirects",
        "0",
    ),
    ("redirects/send", "net.ipv4.conf.all.send_redirects", "0"),
    ("source_route", "net.ipv4.conf.all.accept_source_route", "0"),
    ("martians", "net.ipv4.conf.all.log_martians", "1"),
    ("aslr", "kernel.randomize_va_space", "2"),
    ("kptr", "kernel.kptr_restrict", "2"),
    ("dmesg", "kernel.dmesg_restrict", "1"),
    // An image with fixed content has nothing left to load, and a kernel that
    // will not load a module is one an attacker cannot extend.
    ("modules_locked", "kernel.modules_disabled", "1"),
    // IPv6 is not partially supported. It is off, and "off" is checkable.
    ("ipv6/all", "net.ipv6.conf.all.disable_ipv6", "1"),
    ("ipv6/default", "net.ipv6.conf.default.disable_ipv6", "1"),
];

/// The standing promises, plus the one that follows from the role.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut out: Vec<Expectation> = ALWAYS
        .iter()
        .map(|(facet, key, value)| Expectation {
            id: format!("hardening:{facet}"),
            level: Level::Three,
            origin: Origin::defaulted("hardening"),
            check: Check::CommandOutputContains {
                argv: sysctl(key),
                needle: (*value).to_owned(),
            },
        })
        .collect();

    // Forwarding is the one setting the configuration decides, and it decides
    // it without a field: a machine that runs a network of its own is a
    // router, and one that does not is not.
    let routes = config
        .networks
        .iter()
        .any(|n| n.role.value == Role::Provider);

    out.push(Expectation {
        id: "hardening:ip_forward".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("networks.role"),
        check: Check::CommandOutputContains {
            argv: sysctl("net.ipv4.ip_forward"),
            needle: if routes { "1" } else { "0" }.to_owned(),
        },
    });

    out
}

fn sysctl(key: &str) -> Vec<String> {
    vec!["sysctl".to_owned(), "-n".to_owned(), key.to_owned()]
}
