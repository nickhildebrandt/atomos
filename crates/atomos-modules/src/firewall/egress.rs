// SPDX-License-Identifier: Apache-2.0

//! What leaves the networks this machine serves, beyond what a route
//! permits ([`atomos_config::egress`], [`filtering::UNFORWARDED`]): the
//! addresses no router forwards (norms-r6), the DNS bypass closed (roadmap
//! M5.61), the egress default's denylist (M5.124) and an egress attempt
//! from a network without an internet route -- each written here once, as
//! the table's declarations, the forward chain's rules and the translation
//! that redirects a client's questions.

use std::fmt::Write as _;

use atomos_config::egress::{self, Signal};
use atomos_config::filtering;
use atomos_config::schema::Config;
use atomos_config::schema::firewall::Protocol;

use super::{IDLE, interfaces, pairs};

/// The rules of what leaves, each where the ruleset says it.
#[derive(Debug, PartialEq, Eq, Default)]
pub(super) struct Egress {
    /// What the table declares for them: the set of what no router
    /// forwards and its counter, each redirected client's set, and each
    /// network's counters of its signals (`egress_objects`).
    pub(super) objects: String,
    /// The forward chain's drop of what no router forwards, after the
    /// state check (`unforwarded`).
    pub(super) unforwarded: String,
    /// The forward chain's drops of what a route would carry and the plan
    /// withholds: DNS over TLS and over QUIC, and the denylist, before the
    /// routes (`withheld`).
    pub(super) withheld: String,
    /// The forward chain's last rules: what a network without an internet
    /// route sends to a way out, said and counted before the policy drops
    /// it (`unrouted`).
    pub(super) unrouted: String,
    /// The chain that redirects a client's questions to port 53 to the
    /// machine's resolver (`redirection`).
    pub(super) redirection: String,
}

/// How often the kernel's log says a signal's drop, at most, and the burst
/// above it: the threat feeds' (decision 0092).
const SAID: &str = "limit rate 10/second burst 20 packets";

/// Everything [`Egress`] holds, for `config`.
pub(super) fn egress(config: &Config) -> Egress {
    let mut out = Egress::default();
    unforwarded(config, &mut out);
    dns(config, &mut out);
    denied(config, &mut out);
    unrouted(config, &mut out);
    out
}

/// What no router forwards (norms-r6; RFC 3927 section 7, RFC 6890): on a
/// machine that forwards, a new conversation to or from it dropped and
/// counted, beside the martians the early chain drops.
fn unforwarded(config: &Config, out: &mut Egress) {
    if !config.forwards() {
        return;
    }
    let (set, counter) = (filtering::UNFORWARDED_SET, filtering::UNFORWARDED_COUNTED);
    let _ = writeln!(
        out.objects,
        "\t# What no router forwards: the IANA special-purpose registry's blocks\n\
         \t# that are not forwardable (RFC 3927 7, RFC 6890), but the\n\
         \t# documentation's, where a test plays the internet. Constant, as the\n\
         \t# bogons are (decision 0309).\n\
         \tset {set} {{\n\t\ttype ipv4_addr\n\t\tflags constant, interval\n\
         \t\telements = {{ {} }}\n\t}}\n\
         \tcounter {counter} {{\n\t}}\n",
        filtering::unforwarded().join(", ")
    );
    let _ = writeln!(
        out.unforwarded,
        "\n\t\t# A new conversation to or from an address no router forwards.\n\
         \t\tip saddr @{set} counter name \"{counter}\" drop\n\
         \t\tip daddr @{set} counter name \"{counter}\" drop"
    );
}

/// The DNS bypass closed (roadmap M5.61): on each network whose names this
/// machine serves, a question to port 53 of any address but the machine's
/// own, or a broadcast or a group, redirected to the machine's resolver,
/// each client counted; and DNS over TLS or over QUIC, port 853, crossing
/// to nobody.
fn dns(config: &Config, out: &mut Egress) {
    let closed = egress::closed_dns(config);
    if closed.is_empty() {
        return;
    }
    let (asked, encrypted) = (egress::DNS, egress::ENCRYPTED_DNS);
    let mut rules = String::new();
    for network in &closed {
        let name = &network.name.value;
        let set = egress::redirected_set(name);
        let _ = writeln!(
            out.objects,
            "\t# Each client of {name} whose question to another resolver was\n\
             \t# answered by this machine's, its conversations counted.\n\
             \tset {set} {{\n\t\ttype ipv4_addr\n\t\tsize 65535\n{}\t}}\n",
            IDLE.lines()
        );
        let on = interfaces(config, &[network]);
        // Counted by one rule and redirected by the next: a full set fails
        // the count, and the question is redirected all the same.
        let matched = format!(
            "iifname {on} meta nfproto ipv4 fib daddr type != {{ local, broadcast, multicast }} \
             meta l4proto {{ tcp, udp }} th dport {asked}"
        );
        let _ = writeln!(
            rules,
            "\t\t# {name}'s questions to another resolver, answered by this machine's.\n\
             \t\t{matched} update @{set} {{ ip saddr counter }}\n\
             \t\t{matched} redirect"
        );
        let _ = writeln!(
            out.withheld,
            "\n\t\t# From {name}, DNS over TLS or over QUIC to anybody but this machine.\n\
             \t\tiifname {on} meta l4proto {{ tcp, udp }} th dport {encrypted} counter drop"
        );
    }
    let _ = writeln!(
        out.redirection,
        "\n\tchain redirection {{\n\
         \t\t# A client's question to port 53 of any resolver, answered by this\n\
         \t\t# machine's, where the network's names are this machine's to serve\n\
         \t\t# (roadmap M5.61): its filtering holds for every client, whatever\n\
         \t\t# resolver it was told or chose.\n\
         \t\ttype nat hook prerouting priority dstnat; policy accept;\n\
         {rules}\t}}"
    );
}

/// The egress default (roadmap M5.124, Q-561): each route to a way out
/// carries every port but the denylist's, less the ports a route of the
/// pair names; each drop counted for its network and said, ten a second at
/// most -- a containment signal.
fn denied(config: &Config, out: &mut Egress) {
    let mut counted: Vec<&str> = Vec::new();
    for denied in egress::denied(config) {
        if !counted.contains(&denied.from) {
            counted.push(denied.from);
            declare_signal(out, Signal::Denied, denied.from);
        }
        let _ = writeln!(
            out.withheld,
            "\n\t\t# {} to {}: every port but what worms and spam leave by (Q-561).",
            denied.from, denied.to
        );
        for (from, to) in pairs(config, denied.from, denied.to) {
            let over =
                [Protocol::Tcp, Protocol::Udp].map(|protocol| (protocol, denied.over(protocol)));
            for (protocol, ports) in over.into_iter().filter(|(_, ports)| !ports.is_empty()) {
                let ports: Vec<String> = ports.iter().map(u16::to_string).collect();
                let matched = format!(
                    "iifname \"{}\" oifname \"{}\" {} dport {{ {} }}",
                    from.name,
                    to.name,
                    protocol.word(),
                    ports.join(", ")
                );
                write_signal(&mut out.withheld, Signal::Denied, denied.from, &matched);
            }
        }
    }
}

/// An egress attempt from a network without an internet route (Q-561):
/// what a network this machine serves sends to a way out no route takes it
/// to, counted for its network and said, ten a second at most -- a
/// containment signal -- before the policy drops it.
fn unrouted(config: &Config, out: &mut Egress) {
    for unrouted in egress::unrouted(config) {
        let name = &unrouted.network.name.value;
        declare_signal(out, Signal::Unrouted, name);
        let matched = format!(
            "iifname {} oifname {}",
            interfaces(config, &[unrouted.network]),
            interfaces(config, &unrouted.ways_out)
        );
        let _ = writeln!(
            out.unrouted,
            "\n\t\t# {name} has no route to the internet: what it sends there."
        );
        write_signal(&mut out.unrouted, Signal::Unrouted, name, &matched);
    }
}

/// The counter of `network`'s `signal`, declared.
fn declare_signal(out: &mut Egress, signal: Signal, network: &str) {
    let _ = writeln!(
        out.objects,
        "\tcounter {} {{\n\t}}\n",
        signal.counter(network)
    );
}

/// What `matched` matches, said in the kernel's log as `network`'s
/// `signal`, ten a second at most, and counted and dropped: two rules.
fn write_signal(out: &mut String, signal: Signal, network: &str, matched: &str) {
    let _ = writeln!(
        out,
        "\t\t{matched} {SAID} log prefix \"{}\" level warn\n\
         \t\t{matched} counter name \"{}\" drop",
        signal.said(network),
        signal.counter(network)
    );
}
