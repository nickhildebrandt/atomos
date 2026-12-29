// SPDX-License-Identifier: Apache-2.0

//! IPv6's own rules (A-6, F06, Q-570): the boundary drawn by the set of
//! the links IPv6 is taken on, before the kernel reassembles fragments;
//! that set; and what a host takes of `ICMPv6` where IPv6 is on, written
//! only where a link may take it at all ([`ipv6::taken_anywhere`]).

use std::fmt::Write as _;

use atomos_config::ipv6;
use atomos_config::schema::Config;

use super::{Transport, named};

/// The priority of the boundary's chain on the prerouting hook: below the
/// kernel's reassembly of fragments, at -400, and so below everything else
/// there.
const BOUNDARY_PRIORITY: i32 = -500;

/// Where IPv6 is taken at all, a chain of its own and the first the
/// prerouting hook runs (`boundary` in the baseline): on the links of the
/// set [`ipv6::LINKS`] ([`ipv6_links`]), and on no other -- every network
/// this machine serves, switches or routes is IPv4's alone (F06, Q-570),
/// and so is an interface nobody added. Dropped, counted, before the
/// kernel reassembles fragments, so that a fragment from such a link is
/// never held waiting for the rest, nor the connection tracker asked;
/// with the set empty, all of it.
pub(super) fn ipv6_boundary() -> String {
    format!(
        "\n\tchain boundary {{\n\
         \t\t# IPv6 where this machine joins a network somebody else runs, as a\n\
         \t\t# client (A-6), and nowhere else: what it serves, switches or routes\n\
         \t\t# is IPv4's alone (F06). Before the kernel reassembles fragments,\n\
         \t\t# which it does at -400: a fragment from elsewhere is never held.\n\
         \t\ttype filter hook prerouting priority {BOUNDARY_PRIORITY}; policy accept;\n\
         \t\tiif lo accept\n\
         \t\tmeta nfproto ipv6 iifname != @{} counter drop\n\
         \t}}\n",
        ipv6::LINKS
    )
}

/// The set of the links IPv6 is taken on ([`ipv6::LINKS`]): the interfaces
/// of the networks it may be on ([`ipv6::networks`], A-6) as the image
/// writes it. On a machine with a desktop ([`ipv6::joins_at_run_time`]),
/// one it joins at run time is to be added through the firewall owner's
/// socket (roadmap M21.19, M21.31, not built yet), which is bound to add no
/// interface but one the configuration does not name, never the loopback
/// -- what the proof holds the set to (`Additions::Joined`). On every
/// other machine nothing joins a link at run time, and the set is declared
/// constant, the kernel holding it to what is written here.
pub(super) fn ipv6_links(config: &Config) -> String {
    let networks = ipv6::networks(config);
    let elements = if networks.is_empty() {
        String::new()
    } else {
        format!("\t\telements = {}\n", named(&networks))
    };
    let (changed, flags) = if ipv6::joins_at_run_time(config) {
        (
            "\t# joins at run time on a network nobody named, to be added while it is\n\
             \t# on it by the firewall's owner (roadmap M21.19, not built yet), never\n\
             \t# the loopback or a network named here. Empty, IPv6 is taken nowhere.\n",
            "",
        )
    } else {
        (
            "\t# joins at run time: none, as only a desktop joins a link nobody named.\n\
             \t# Empty, IPv6 is taken nowhere.\n",
            "\t\tflags constant\n",
        )
    };
    format!(
        "\t# The links IPv6 is taken on: those of the networks this machine joins\n\
         \t# as a client and somebody else runs (A-6), as written here, and one it\n\
         {changed}\
         \tset {} {{\n\t\ttype ifname\n{flags}{elements}\t}}\n\n",
        ipv6::LINKS
    )
}

/// What a host takes of `ICMPv6` where IPv6 is on (`neighbours` in the
/// baseline): [`ipv6::ESSENTIALS`], each from the link alone, by its hop
/// limit -- and every other `ICMPv6` message dropped, counted. Nothing
/// where no link may take IPv6 ([`ipv6::taken_anywhere`]).
pub(super) fn neighbours(config: &Config) -> String {
    if !ipv6::taken_anywhere(config) {
        return String::new();
    }
    let mut out = String::from(
        "\n\t\t# What a host needs of ICMPv6 where IPv6 is on (RFC 4890 4.4). The\n\
         \t\t# errors of its own conversations -- Packet Too Big among them, which\n\
         \t\t# path MTU discovery is (RFC 8201) -- are related, above; the rest\n\
         \t\t# comes from the link alone, which its hop limit proves.\n",
    );
    for essential in ipv6::ESSENTIALS {
        let types = match essential.types {
            [one] => (*one).to_owned(),
            several => format!("{{ {} }}", several.join(", ")),
        };
        let source = if essential.link_local_source {
            format!(" ip6 saddr {}", atomos_ip_address::IPV6_LINK_LOCAL)
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "\t\ticmpv6 type {types} ip6 hoplimit {}{source} accept\t# {}",
            essential.hop_limit, essential.because
        );
    }
    out.push_str(
        "\t\t# Every other ICMPv6 message: an echo, as over IPv4 on a network this\n\
         \t\t# machine does not serve (Q-255), and what a host does not act on. A\n\
         \t\t# redirect (RFC 4890 4.4.4) the tracker found invalid above, as no\n\
         \t\t# conversation begins with one; this holds it too.\n",
    );
    let _ = writeln!(
        out,
        "\t\tmeta l4proto {} counter drop",
        Transport::Icmpv6.word()
    );
    out
}
