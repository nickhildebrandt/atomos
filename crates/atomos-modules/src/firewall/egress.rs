// SPDX-License-Identifier: Apache-2.0

//! What leaves the networks this machine serves, beyond what a route
//! permits ([`atomos_config::egress`], [`filtering::UNFORWARDED`]): the
//! addresses no router forwards (norms-r6), the DNS bypass closed (roadmap
//! M5.61), the egress default's denylist (M5.124) and an egress attempt
//! from a network without an internet route -- each made here once, as the
//! table's declarations, the forward chain's rules and the translation that
//! redirects a client's questions.

use atomos_config::egress::{self, Signal};
use atomos_config::filtering;
use atomos_config::schema::Config;
use atomos_config::schema::firewall::Protocol;
use atomos_modulekit::module::Error;
use atomos_ruleset::rules::make::{self, COUNTER, DROP};
use atomos_ruleset::rules::{
    AddressKind, Base, Chain, ChainKind, Counter, Field, Hook, Key, Match, Per, Policy, Rate, Rule,
    Set, Term, Values, Verdict, families,
};

use super::{HELD, IDLE, destination_port, headed, interface_names, ipv4s, pairs};

/// The rules of what leaves, each where the ruleset says it.
#[derive(Debug, PartialEq, Eq, Default)]
pub(super) struct Egress {
    /// The sets the table declares for them: the set of what no router
    /// forwards, and each redirected client's set.
    pub(super) sets: Vec<Set>,
    /// The counters the table declares for them: of what no router
    /// forwards, and each network's of its signals.
    pub(super) counters: Vec<Counter>,
    /// The forward chain's drops of what no router forwards, after the
    /// state check.
    pub(super) unforwarded: Vec<Rule>,
    /// The forward chain's drops of what a route would carry and the plan
    /// withholds: DNS over TLS and over QUIC, and the denylist, before the
    /// routes.
    pub(super) withheld: Vec<Rule>,
    /// The forward chain's last rules: what a network without an internet
    /// route sends to a way out, said and counted before the policy drops
    /// it.
    pub(super) unrouted: Vec<Rule>,
    /// The chain that redirects a client's questions to port 53 to the
    /// machine's resolver, where a network's names are this machine's to
    /// serve.
    pub(super) redirection: Option<Chain>,
}

/// The priority of the redirection's chain on the prerouting hook:
/// nftables' `dstnat`.
const DESTINATION_TRANSLATION: i32 = -100;

/// Everything [`Egress`] holds, for `config`.
///
/// # Errors
///
/// [`Error::Unsupported`]: a block of what no router forwards that is no
/// IPv4 prefix the ruleset can hold, which the registry never gives.
pub(super) fn egress(config: &Config) -> Result<Egress, Error> {
    let mut out = Egress::default();
    unforwarded(config, &mut out)?;
    dns(config, &mut out);
    denied(config, &mut out);
    unrouted(config, &mut out);
    Ok(out)
}

/// What no router forwards (norms-r6; RFC 3927 section 7, RFC 6890): on a
/// machine that forwards, a new conversation to or from it dropped and
/// counted, beside the martians the early chain drops.
fn unforwarded(config: &Config, out: &mut Egress) -> Result<(), Error> {
    if !config.forwards() {
        return Ok(());
    }
    let (set, counter) = (filtering::UNFORWARDED_SET, filtering::UNFORWARDED_COUNTED);
    let mut declared = Set::new(set, Key::Ipv4).commented(
        "What no router forwards: the IANA special-purpose registry's blocks\n\
         that are not forwardable (RFC 3927 7, RFC 6890), but the\n\
         documentation's, where a test plays the internet. Constant, as the\n\
         bogons are (decision 0309).",
    );
    declared.constant = true;
    declared.interval = true;
    declared.elements = Some(Values::Intervals(ipv4s(&filtering::unforwarded())?));
    out.sets.push(declared);
    out.counters.push(declared_counter(counter));
    out.unforwarded.extend(headed(
        [Field::Ipv4Source, Field::Ipv4Destination]
            .into_iter()
            .map(|field| Rule::of(vec![make::member(field, set), make::counter(counter), DROP]))
            .collect(),
        "A new conversation to or from an address no router forwards.",
    ));
    Ok(())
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
    let mut rules = Vec::new();
    for network in &closed {
        let name = &network.name.value;
        let set = egress::redirected_set(name);
        let mut declared = Set::new(set.as_str(), Key::Ipv4).commented(format!(
            "Each client of {name} whose question to another resolver was\n\
             answered by this machine's, its conversations counted."
        ));
        declared.size = Some(HELD);
        out.sets.push(IDLE.on(declared));
        let on = interface_names(config, &[network]);
        // Counted by one rule and redirected by the next: a full set fails
        // the count, and the question is redirected all the same.
        let matched = vec![
            make::names(Field::InputInterface, &on),
            make::family(families::IPV4),
            Term::Match(Match::Destination {
                per_interface: false,
                negated: true,
                kinds: vec![
                    AddressKind::Local,
                    AddressKind::Broadcast,
                    AddressKind::Multicast,
                ],
            }),
            make::tcp_or_udp(),
            make::port(Field::TransportDestinationPort, egress::DNS),
        ];
        let mut counted = matched.clone();
        counted.push(make::update_counted(set, Field::Ipv4Source));
        let mut redirected = matched;
        redirected.push(Term::Verdict(Verdict::Redirect));
        rules.push(Rule::of(counted).headed(format!(
            "{name}'s questions to another resolver, answered by this machine's."
        )));
        rules.push(Rule::of(redirected));
        out.withheld.push(
            Rule::of(vec![
                make::names(Field::InputInterface, &on),
                make::tcp_or_udp(),
                make::port(Field::TransportDestinationPort, egress::ENCRYPTED_DNS),
                COUNTER,
                DROP,
            ])
            .headed(format!(
                "From {name}, DNS over TLS or over QUIC to anybody but this machine."
            )),
        );
    }
    out.redirection = Some(Chain {
        name: "redirection".to_owned(),
        line: 0,
        comment: Some(
            "A client's question to port 53 of any resolver, answered by this\n\
             machine's, where the network's names are this machine's to serve\n\
             (roadmap M5.61): its filtering holds for every client, whatever\n\
             resolver it was told or chose."
                .to_owned(),
        ),
        base: Some(Base {
            kind: ChainKind::Nat,
            hook: Hook::Prerouting,
            priority: DESTINATION_TRANSLATION,
            policy: Policy::Accept,
        }),
        rules,
    });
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
            out.counters
                .push(declared_counter(&Signal::Denied.counter(denied.from)));
        }
        let mut rules = Vec::new();
        for (from, to) in pairs(config, denied.from, denied.to) {
            let over =
                [Protocol::Tcp, Protocol::Udp].map(|protocol| (protocol, denied.over(protocol)));
            for (protocol, ports) in over.into_iter().filter(|(_, ports)| !ports.is_empty()) {
                let matched = vec![
                    make::names(Field::InputInterface, &[from.name.as_str()]),
                    make::names(Field::OutputInterface, &[to.name.as_str()]),
                    make::ports(destination_port(protocol), &ports),
                ];
                rules.extend(signalled(Signal::Denied, denied.from, matched));
            }
        }
        out.withheld.extend(headed(
            rules,
            &format!(
                "{} to {}: every port but what worms and spam leave by (Q-561).",
                denied.from, denied.to
            ),
        ));
    }
}

/// An egress attempt from a network without an internet route (Q-561):
/// what a network this machine serves sends to a way out no route takes it
/// to, counted for its network and said, ten a second at most -- a
/// containment signal -- before the policy drops it.
fn unrouted(config: &Config, out: &mut Egress) {
    for unrouted in egress::unrouted(config) {
        let name = &unrouted.network.name.value;
        out.counters
            .push(declared_counter(&Signal::Unrouted.counter(name)));
        let matched = vec![
            make::names(
                Field::InputInterface,
                &interface_names(config, &[unrouted.network]),
            ),
            make::names(
                Field::OutputInterface,
                &interface_names(config, &unrouted.ways_out),
            ),
        ];
        out.unrouted.extend(headed(
            signalled(Signal::Unrouted, name, matched).into(),
            &format!("{name} has no route to the internet: what it sends there."),
        ));
    }
}

/// The counter `name`, declared.
fn declared_counter(name: &str) -> Counter {
    Counter {
        name: name.to_owned(),
        line: 0,
        comment: None,
    }
}

/// What `matched` matches, said in the kernel's log as `network`'s
/// `signal`, ten a second at most, and counted and dropped: two rules.
fn signalled(signal: Signal, network: &str, matched: Vec<Term>) -> [Rule; 2] {
    let mut said = matched.clone();
    said.extend([
        make::limit(Rate::within(10, Per::Second).burst(20)),
        make::log(signal.said(network)),
    ]);
    let mut dropped = matched;
    dropped.extend([make::counter(signal.counter(network)), DROP]);
    [Rule::of(said), Rule::of(dropped)]
}
