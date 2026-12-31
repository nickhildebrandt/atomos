// SPDX-License-Identifier: Apache-2.0

//! What the machine's tunnels carry, in the ruleset: each tunnel's prefixes
//! leaving by it alone (attack-r7-1), and what each link between sites
//! (Q-274) forwards both ways.

use std::fmt::Write as _;

use atomos_config::schema::Config;

/// What every tunnel of the machine carries leaving by that tunnel alone,
/// the same rules first in the `forward` chain and in the `output` chain
/// (attack-r7-1, `TunnelVision`, CVE-2024-3661): a packet to a prefix a
/// tunnel carries, forwarded from a client or sent by this machine, is
/// dropped on every other link -- before a conversation's packets are let
/// through, so that one begun through the tunnel goes nowhere else either.
/// The tunnel's table, asked before `main`, routes them into the tunnel
/// while it is up; while it is not -- before the vault answers its key
/// (decision 0032), while its profile is down or restarted -- a DHCP
/// lease's route or a way out's default would take them out in the clear,
/// and this is what holds then. Written from the one list the tunnel's
/// routes are ([`Config::carried`]), loaded before anything brings a
/// network up, and the same before and after the atomos Network Manager
/// takes the links over. Nothing for a machine with no tunnel. `also` names
/// the links besides the tunnel a packet may leave by: in `output`, `lo`,
/// which what the machine sends to its own address on a tunnel's network
/// leaves by, as a network of its own holds the machine's address. And
/// each tunnel's own `beside` -- the pods' tunnel's, the bridge a member's
/// pods are on and their own interfaces --: a name that ends in `*`, the
/// start of names, is a term of its own, as nftables matches no such name
/// in a set.
pub(super) fn carried(config: &Config, also: &[&str]) -> String {
    let mut out = String::new();
    for tunnel in config.carried() {
        if tunnel.prefixes.is_empty() {
            continue;
        }
        let prefixes: Vec<String> = tunnel.prefixes.iter().map(ToString::to_string).collect();
        let (started, named): (Vec<&str>, Vec<&str>) = also
            .iter()
            .copied()
            .chain(tunnel.beside.iter().map(String::as_str))
            .partition(|link| link.ends_with('*'));
        let mut links: Vec<String> = named.iter().map(|link| format!("\"{link}\"")).collect();
        links.push(format!("\"{}\"", tunnel.interface));
        let mut leaving = if links.len() == 1 {
            format!("oifname != {}", links.join(""))
        } else {
            format!("oifname != {{ {} }}", links.join(", "))
        };
        for start in started {
            let _ = write!(leaving, " oifname != \"{start}\"");
        }
        let _ = writeln!(
            out,
            "\t\t# What the tunnel {name} carries leaves by it alone.\n\
             \t\tip daddr {{ {prefixes} }} {leaving} counter drop",
            name = tunnel.interface,
            prefixes = prefixes.join(", ")
        );
    }
    out
}

/// What each link between sites (Q-274) forwards, written to `out`: each
/// network the link names of this end to each it names of the other, and
/// back -- a connection opened either way, on every port, its answers let
/// back by the connection table -- by address, as the tunnel lets in
/// nothing else from the other end. A network the link does not name
/// crosses in neither direction (realuse-r12-1).
pub(super) fn links_forwarding(config: &Config, out: &mut String) {
    for link in &config.links {
        let _ = writeln!(
            out,
            "\n\t\t# The link {} to {}: the networks it names, both ways, and nothing else.",
            link.name, link.peer.name
        );
        for own in &link.sends {
            for theirs in &link.peer.carries {
                for rule in link.forwarding(own, theirs) {
                    let _ = writeln!(out, "\t\t{rule}");
                }
            }
        }
    }
}
