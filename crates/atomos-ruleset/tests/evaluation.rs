// SPDX-License-Identifier: Apache-2.0

//! The evaluation held to the kernel's semantics, packet by packet: every
//! ruleset of a generated family, every packet of a bounded domain that
//! reaches every atom its rules tell apart, and every run-time state of
//! its sets and limits -- the first-match core proved by exhaustive
//! enumeration on the stable toolchain, where a model checker would need a
//! nightly one (decision 0259's open question; the brief's addendum of
//! archreview-r6).
//!
//! The oracle is an interpreter of its own here: one packet, one state of
//! the world, the chains in the kernel's order, the first rule that
//! decides. It shares nothing with the evaluation but the ruleset read.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use atomos_ruleset::evaluation::{Additions, Evaluation, Fate, Included, Load, Outcome, Place};
use atomos_ruleset::proof;
use atomos_ruleset::rules::{
    self, AddressKind, ChainKind, Field, Hook, Interval, Match, Meter, Policy, Ruleset, Statement,
    Term, Values, Verdict, families, protocols, states,
};
use atomos_ruleset::space::{Atoms, Boundaries, Class, Dimension, NO_INTERFACE, NO_SOCKET, Space};
use proptest::prelude::*;

/// One concrete packet: a value of every field a generated rule reads.
#[derive(Debug, Clone, Copy)]
struct Packet {
    /// IPv4 or IPv6; over IPv6 its addresses are the same numbers, IPv4's
    /// mapped into IPv6's space.
    family: u128,
    /// Its hop limit, an IPv6 packet's: the link's 255 on port 22, and 1.
    hops: u128,
    input: &'static str,
    output: Option<&'static str>,
    protocol: u128,
    source: u128,
    target: u128,
    port: u128,
    state: u128,
    flags: u128,
    /// The window it announces: none on a bare ACK -- a zero window's, or
    /// the SYN proxy's answer -- and some on a SYN.
    window: u128,
    /// What its destination is to the machine (`space::destination`).
    destination: u128,
    /// Whether a route leads back (`space::reverse_path`).
    reverse_path: u128,
    fragment: bool,
    /// The account whose socket sent it, for what the machine sends; none
    /// for one no process's socket sent -- an arriving packet, or the
    /// kernel's own.
    owner: Option<&'static str>,
    /// The bits of its connection's mark the rules on its way set so far:
    /// none as it begins.
    marked: u32,
}

/// What the world was asked on one packet's way, and answered: whether the
/// set filled at run time of a place among the table's sets holds a value,
/// or an interface's name, whether the limit or meter of the rule at a line
/// is over -- or, for a set's update without a meter, whether the set is
/// full -- whether what the packet carries is the value the rule at a line
/// compares it with, whether the time its connection has left is as the
/// rule at a line compares it, and whether earlier packets of its
/// connection left a bit of its mark set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Question {
    Listed(usize, u128),
    Named(&'static str),
    Over(usize),
    Carried(usize),
    Expiring(usize),
    Marked(u32),
}

impl Packet {
    /// Its value of `field`; `None` where it has no such field.
    fn value(&self, field: Field) -> Option<u128> {
        let ipv4 = self.family == families::IPV4;
        Some(match field {
            Field::Family => self.family,
            Field::Protocol => self.protocol,
            Field::Ipv4Source if ipv4 => self.source,
            Field::Ipv4Destination if ipv4 => self.target,
            Field::Ipv6Source if !ipv4 => self.source,
            Field::Ipv6Destination if !ipv4 => self.target,
            Field::Ipv6HopLimit if !ipv4 => self.hops,
            Field::TcpDestinationPort if self.protocol == protocols::TCP => self.port,
            Field::UdpDestinationPort if self.protocol == protocols::UDP => self.port,
            Field::TransportDestinationPort => self.port,
            Field::TcpWindow if self.protocol == protocols::TCP => self.window,
            Field::ConnectionState => self.state,
            _ => return None,
        })
    }

    /// Whether its `field` is one of `values`; `None` where it has no such
    /// field, which no test of it holds for, `!=` or not.
    fn equals(&self, field: Field, values: &Values) -> Option<bool> {
        match (field, values) {
            (Field::InputInterface, Values::Names(names)) => {
                Some(names.iter().any(|name| name == self.input))
            }
            (Field::OutputInterface, Values::Names(names)) => {
                Some(names.iter().any(|name| Some(name.as_str()) == self.output))
            }
            // Of no process's socket, the kernel ends the rule.
            (Field::SocketUser, Values::Names(names)) => {
                let owner = self.owner?;
                Some(names.iter().any(|name| name == owner))
            }
            (_, Values::Intervals(intervals)) => {
                let value = self.value(field)?;
                Some(
                    intervals
                        .iter()
                        .any(|interval| interval.first <= value && value <= interval.last),
                )
            }
            (_, Values::Names(_)) => None,
        }
    }
}

/// A state of the world, as far as one packet's way asked about it.
type World = BTreeMap<Question, bool>;

/// Where and how a packet's way ended: 0 accepted, 1 dropped, 2 taken by
/// the SYN proxy, 3 refused with a reset; the table, chain and rule.
type Concrete = (u8, Option<(usize, usize, Option<usize>)>);

const A: &str = "a";
const B: &str = "b";
/// An interface no name of the ruleset is.
const UNNAMED: &str = "x";

fn address(text: &str) -> u128 {
    u128::from(u32::from(
        text.parse::<std::net::Ipv4Addr>().expect("an address"),
    ))
}

/// Every packet of the domain.
fn packets() -> Vec<Packet> {
    let mut all = Vec::new();
    for family in [families::IPV4, families::IPV6] {
        for input in [A, UNNAMED] {
            for (destination, output) in [(0, None), (4, Some(B))] {
                for protocol in [protocols::TCP, protocols::UDP] {
                    for source in [address("10.0.0.1"), address("192.0.2.1")] {
                        for target in [address("8.8.8.8"), address("10.0.0.9")] {
                            for port in [22, 53] {
                                for state in [states::NEW, states::ESTABLISHED, states::INVALID] {
                                    // `syn`, `syn` with `fin`, `ack`.
                                    for flags in [2, 3, 16] {
                                        for reverse_path in [0, 2] {
                                            for fragment in [false, true] {
                                                all.push(Packet {
                                                    family,
                                                    hops: if port == 22 { 255 } else { 1 },
                                                    input,
                                                    output,
                                                    protocol,
                                                    source,
                                                    target,
                                                    port,
                                                    state,
                                                    flags,
                                                    window: if flags == 16 { 0 } else { 600 },
                                                    destination,
                                                    reverse_path,
                                                    fragment,
                                                    owner: None,
                                                    marked: 0,
                                                });
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    all
}

/// The rules a generated chain draws from: every kind of test, statement
/// and verdict the evaluation models, the run-time set `s`, the fixed set
/// `k`, the meters' sets `m` and `n`, the named limit `l`, the sets of
/// interfaces `c`, fixed, and `t`, filled at run time, the set `w` the
/// output hook alone writes, the connection's mark -- its bit 0x1 set
/// unconditionally, 0x2 before a limit and after a meter, 0x4 past a limit
/// alone -- and the time the connection has left.
const RULES: &[&str] = &[
    "iifname \"a\" accept",
    "iifname != \"b\" tcp dport 22 accept",
    "ip saddr @s drop",
    "ip saddr != @s accept",
    "ip saddr @k drop",
    "ct state established,related accept",
    "ct state invalid drop",
    "udp dport { 53, 80 } accept",
    "limit rate over 10/second drop",
    "update @m { ip saddr limit rate over 1/second } drop",
    "update @n { ip saddr } accept",
    "iifname . meta l4proto . th dport != { \"a\" . tcp . 22 } ip saddr @s drop",
    "tcp flags & (fin|syn) == fin|syn drop",
    "fib daddr . iif type != { local, broadcast, multicast } drop",
    "ip daddr 8.8.8.0/24 drop",
    "meta l4proto { tcp, udp } counter accept",
    "oifname \"b\" drop",
    "ip saddr 10.0.0.0/31 ip daddr @s accept",
    "add @m { ip saddr ct count over 3 } drop",
    "limit name \"l\" drop",
    "ip daddr != { 8.8.8.8 } log prefix \"seen \" level warn drop",
    "tcp dport != 53 ct state new synproxy mss 1460 wscale 7 timestamp sack-perm",
    "fib saddr type local drop",
    "fib saddr oif missing drop",
    "iifname . meta l4proto { \"a\" . tcp, \"b\" . udp } accept",
    "ip saddr != @k accept",
    "fib daddr . iif type unicast drop",
    "fib daddr type unicast accept",
    "udp dport 53 @th,64,32 0x1000000 update @m { ip saddr limit rate over 1/second } drop",
    "update @n { ip saddr counter } drop",
    "@th,0,8 7 accept",
    "tcp window 0 drop",
    "tcp window != { 1-599, 601-65535 } accept",
    "iifname @c accept",
    "oifname != @c drop",
    "iifname @t accept",
    "ip6 hoplimit 255 ip6 saddr ::a00:0/120 accept",
    "meta nfproto ipv6 meta l4proto udp drop",
    "oifname != @t accept",
    "tcp window set 1",
    "tcp dport 22 tcp window set 1 accept",
    "tcp window set 1 drop",
    "ct mark & 0x1 == 0x1 drop",
    "ct mark set ct mark | 0x1",
    "ct mark & 0x3 == 0x2 accept",
    "ct state new ct mark set ct mark | 0x2 limit rate over 10/second ct mark set ct mark | 0x4 drop",
    "ct mark & 0x4 == 0x4 reject with tcp reset",
    "tcp dport 22 reject with tcp reset",
    "meta l4proto { tcp, udp } th dport 53 ct mark set ct mark | 0x1 reject with tcp reset",
    "ip saddr @w drop",
    "ip saddr != @w accept",
    "ct mark & 0x2 == 0x0 update @m { ip saddr limit rate over 1/second } ct mark set ct mark | 0x2",
    "ct state established ct expiration > 2m ct mark & 0x1 == 0x0 accept",
    "ct expiration <= 30s drop",
    "tcp dport 853 reject with tcp reset",
    "update @s { ip saddr } counter",
    "ip saddr @s reject with tcp reset",
];

/// The rules a chain before the connection tracker draws from: no
/// connection's field, and `notrack`.
const EARLY: &[&str] = &[
    "iifname \"a\" udp dport 53 notrack",
    "ip saddr @k drop",
    "tcp flags & (fin|syn) == fin|syn drop",
    "fib saddr . mark . iif oif missing drop",
    "ip saddr @s limit rate 1/second accept",
    "iifname \"a\" meta mark set iifname map { \"a\" : 7 }",
    "meta mark set iifname map { \"b\" : 7 } accept",
    "meta mark set 3",
    "iifname \"a\" meta mark set iifname map { \"a\" : 7, \"b\" : 8 }",
    "tcp window 0 notrack",
    "meta nfproto ipv6 iifname != @t drop",
    "iifname != @c ip6 hoplimit != 255 drop",
    "tcp window 0 notrack tcp window set 1",
];

/// A ruleset of the family: a chain before fragments are reassembled, an
/// early chain and the input and forward chains, each with the rules
/// `early`, `input` and `forward` pick -- the forward chain's from those
/// but the SYN proxy, which only the input hook has -- and the policies
/// `policies` says; and an output chain that writes `w`, which no
/// arriving packet meets.
fn ruleset(early: &[usize], input: &[usize], forward: &[usize], policies: (bool, bool)) -> String {
    let crossing: Vec<&str> = RULES
        .iter()
        .copied()
        .filter(|rule| !rule.contains("synproxy"))
        .collect();
    let written = |rules: &[usize], from: &[&str]| -> String {
        rules
            .iter()
            .flat_map(|rule| ["\t\t", from[rule % from.len()], "\n"])
            .collect()
    };
    let policy = |accept: bool| if accept { "accept" } else { "drop" };
    format!(
        "flush ruleset\n\ntable inet atomos {{\n\tset s {{\n\t\ttype ipv4_addr\n\t\tflags interval\n\t}}\n\
         \tset k {{\n\t\ttype ipv4_addr\n\t\tflags constant, interval\n\t\telements = {{ 10.0.0.1, 10.0.0.9 }}\n\t}}\n\
         \tset m {{\n\t\ttype ipv4_addr\n\t\tsize 65535\n\t\tflags dynamic\n\t}}\n\
         \tset n {{\n\t\ttype ipv4_addr\n\t\tsize 65535\n\t\tflags dynamic,timeout\n\t\ttimeout 10m\n\t}}\n\
         \tset c {{\n\t\ttype ifname\n\t\tflags constant\n\t\telements = {{ \"a\" }}\n\t}}\n\
         \tset t {{\n\t\ttype ifname\n\t}}\n\
         \tset w {{\n\t\ttype ipv4_addr\n\t\tsize 65535\n\t\tflags dynamic\n\t}}\n\
         \tlimit l {{\n\t\trate over 5/second\n\t}}\n\
         \tchain fragments {{\n\t\ttype filter hook prerouting priority -450; policy accept;\n\
         \t\tip frag-off & 0x3fff != 0 fib daddr type local drop\n\
         \t\texthdr frag exists fib daddr type local drop\n\t}}\n\
         \tchain early {{\n\t\ttype filter hook prerouting priority raw; policy accept;\n{}\t}}\n\
         \tchain input {{\n\t\ttype filter hook input priority filter; policy {};\n{}\t}}\n\
         \tchain forward {{\n\t\ttype filter hook forward priority filter; policy {};\n{}\t}}\n\
         \tchain sent {{\n\t\ttype filter hook output priority filter; policy accept;\n\
         \t\tudp sport 51820 update @w {{ ip daddr }}\n\t}}\n}}\n",
        written(early, EARLY),
        policy(policies.0),
        written(input, RULES),
        policy(policies.1),
        written(forward, &crossing),
    )
}

/// Whether the SYN proxy takes `packet`: a TCP segment of `syn` or `ack`
/// alone among `fin`, `syn`, `rst` and `ack`.
fn proxied(packet: &Packet) -> bool {
    packet.protocol == protocols::TCP && [0b10, 0b1_0000].contains(&(packet.flags & 0b1_0111))
}

/// A packet's way stopped at a question its world has no answer to yet.
struct Unanswered(Question);

/// The answer `world` gives to `question`: under [`Load::Within`] no limit
/// or meter is over and every set takes what is added to it, which only
/// the sets filled at run time are left to ask.
fn asked(world: &World, load: Load, question: Question) -> Result<bool, Unanswered> {
    match (question, load) {
        (Question::Over(_), Load::Within) => Ok(false),
        _ => world.get(&question).copied().ok_or(Unanswered(question)),
    }
}

/// Whether the set `set` holds `packet`'s `field` in `world`: `None` where
/// the packet has no such field -- an IPv6 packet has no IPv4 address to
/// ask about -- and the lookup does not hold, `!=` or not.
fn member(
    ruleset: &Ruleset,
    field: Field,
    set: &str,
    packet: &Packet,
    (world, load, written): (&World, Load, &[(String, u128)]),
) -> Result<Option<bool>, Unanswered> {
    let (place, declared) = ruleset.tables[0]
        .sets
        .iter()
        .enumerate()
        .find(|(_, declared)| declared.name == set)
        .expect("declared");
    let interface = match field {
        Field::InputInterface => Some(packet.input),
        // A packet to the machine leaves by none, which no name is.
        Field::OutputInterface => Some(packet.output.unwrap_or("")),
        _ => None,
    };
    // A constant set holds what the ruleset gives it, and nothing changes
    // it; any other is the world's to fill.
    Ok(Some(match (interface, &declared.elements) {
        (Some(name), Some(Values::Names(names))) if declared.constant => {
            names.iter().any(|known| known == name)
        }
        (Some(name), _) if !declared.constant => asked(world, load, Question::Named(name))?,
        (Some(_), _) => false,
        (None, elements) => {
            let Some(value) = packet.value(field) else {
                return Ok(None);
            };
            if declared.constant {
                match elements {
                    Some(Values::Intervals(intervals)) => intervals
                        .iter()
                        .any(|interval| interval.first <= value && value <= interval.last),
                    _ => false,
                }
            } else if written
                .iter()
                .any(|(named, held)| named == set && *held == value)
            {
                // A rule on the packet's way put it there.
                true
            } else {
                asked(world, load, Question::Listed(place, value))?
            }
        }
    }))
}

/// Whether `test` holds of `packet` in `world`, the rules before it on its
/// way having put `written` into their sets -- the kernel's semantics, said
/// again.
fn holds(
    ruleset: &Ruleset,
    line: usize,
    test: &Match,
    packet: &Packet,
    (world, load, written): (&World, Load, &[(String, u128)]),
) -> Result<bool, Unanswered> {
    let over = |matches_when_over: bool| -> Result<bool, Unanswered> {
        Ok(asked(world, load, Question::Over(line))? == matches_when_over)
    };
    Ok(match test {
        Match::Field {
            field,
            negated,
            values,
        } => packet
            .equals(*field, values)
            .is_some_and(|equal| equal != *negated),
        Match::Concatenation {
            fields,
            negated,
            tuples,
        } => {
            let any = tuples.iter().any(|tuple| {
                fields
                    .iter()
                    .zip(tuple)
                    .all(|(field, values)| packet.equals(*field, values) == Some(true))
            });
            any != *negated
        }
        Match::Member {
            field,
            negated,
            set,
        } => member(ruleset, *field, set, packet, (world, load, written))?
            .is_some_and(|held| held != *negated),
        Match::Flags {
            mask,
            value,
            negated,
        } => {
            packet.protocol == protocols::TCP
                && ((packet.flags & u128::from(*mask) == u128::from(*value)) != *negated)
        }
        Match::Fragment => packet.fragment && packet.family == families::IPV4,
        Match::Ipv6Fragment => packet.fragment && packet.family == families::IPV6,
        Match::Destination {
            per_interface,
            negated,
            kinds,
        } => {
            let is = kinds.iter().any(|kind| match kind {
                AddressKind::Local => {
                    packet.destination == 0 || (!per_interface && packet.destination == 1)
                }
                AddressKind::Broadcast => packet.destination == 2,
                AddressKind::Multicast => packet.destination == 3,
                AddressKind::Unicast => {
                    packet.destination == 4 || (*per_interface && packet.destination == 1)
                }
            });
            is != *negated
        }
        // Every source of the domain is foreign.
        Match::Source { negated, .. } => *negated,
        Match::ReversePathMissing { strict } => {
            packet.reverse_path == 2 || (*strict && packet.reverse_path == 1)
        }
        // A set's update without a meter matches while the set takes the
        // key, which it does but when full: "over" here.
        // An IPv6 packet has no IPv4 address to key a set by: no match.
        Match::Update { key, .. } if packet.value(*key).is_none() => false,
        Match::Update { meter, .. } => match meter {
            Some(Meter::RateOver | Meter::CountOver) => over(true)?,
            Some(Meter::RateWithin) | None => over(false)?,
        },
        Match::Limit { over: when } => over(*when)?,
        Match::NamedLimit(name) => over(
            ruleset.tables[0]
                .limits
                .iter()
                .find(|limit| &limit.name == name)
                .expect("declared")
                .over,
        )?,
        // A limit a variable names: the one the table's variables say.
        Match::LimitOf(variable) => over(
            ruleset.tables[0]
                .limits
                .iter()
                .find(|limit| ruleset.tables[0].variables.get(variable) == Some(&limit.name))
                .expect("declared")
                .over,
        )?,
        // The packets of the domain carry no content: what they carry is
        // the world's to say, under either load.
        Match::Carried { .. } => asked(world, load, Question::Carried(line))?,
        // What a connection has left is the tracker's to say, under either
        // load; a packet of no connection has none to read.
        Match::Expiration { .. } => {
            tracked(packet.state) && asked(world, load, Question::Expiring(line))?
        }
        Match::ConnectionMark { mask, value } => {
            mark_holds(ruleset, (*mask, *value), packet, (world, load))?
        }
    })
}

/// Whether a packet in `state` has a connection the tracker follows, whose
/// mark the kernel reads: not an invalid one, nor an untracked one.
fn tracked(state: u128) -> bool {
    [states::NEW, states::ESTABLISHED, states::RELATED].contains(&state)
}

/// The bits of a connection's mark earlier packets may have left set under
/// `load`: those a statement of the ruleset sets -- under [`Load::Within`],
/// one that no limit or meter going over stands before in its rule, which
/// no packet within the limits passes. No program but the ruleset writes a
/// connection's mark.
fn left_set(ruleset: &Ruleset, load: Load) -> u32 {
    let table = &ruleset.tables[0];
    let mut bits = 0;
    for rule in table.chains.iter().flat_map(|chain| &chain.rules) {
        for term in &rule.terms {
            let over = match term {
                Term::Match(Match::Limit { over }) => *over,
                Term::Match(Match::Update { meter, .. }) => {
                    matches!(meter, Some(Meter::RateOver | Meter::CountOver))
                }
                Term::Match(Match::NamedLimit(name)) => table
                    .limits
                    .iter()
                    .any(|limit| &limit.name == name && limit.over),
                Term::Statement(Statement::ConnectionMark(set)) => {
                    bits |= set;
                    false
                }
                _ => false,
            };
            if over && load == Load::Within {
                break;
            }
        }
    }
    bits
}

/// Whether the connection's mark of `packet` under `mask` is `value` in
/// `world`: never for a packet of no connection; each bit set where a rule
/// on its way set it, else as earlier packets left it.
fn mark_holds(
    ruleset: &Ruleset,
    (mask, value): (u32, u32),
    packet: &Packet,
    (world, load): (&World, Load),
) -> Result<bool, Unanswered> {
    if !tracked(packet.state) {
        return Ok(false);
    }
    let left = left_set(ruleset, load);
    for bit in (0..32)
        .map(|shift| 1_u32 << shift)
        .filter(|bit| mask & bit != 0)
    {
        let set = packet.marked & bit != 0
            || (left & bit != 0 && asked(world, load, Question::Marked(bit))?);
        if set != (value & bit != 0) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// What becomes of `packet` in `world`: the interpreter.
fn interpreted(
    ruleset: &Ruleset,
    packet: &Packet,
    world: (&World, Load),
) -> Result<Concrete, Unanswered> {
    let mut packet = *packet;
    let (world, load) = world;
    // What the rules on its way put into their sets: a set's and a value.
    let mut written: Vec<(String, u128)> = Vec::new();
    let table = &ruleset.tables[0];
    let mut hooked: Vec<(i32, Hook, usize)> = table
        .chains
        .iter()
        .enumerate()
        .filter_map(|(index, chain)| {
            let base = chain.base?;
            (base.kind == ChainKind::Filter).then_some((base.priority, base.hook, index))
        })
        .collect();
    hooked.sort_by_key(|(priority, ..)| *priority);
    let local = packet.destination != 4;
    let hooks: &[Hook] = if packet.input.is_empty() {
        &[Hook::Output, Hook::Postrouting]
    } else if local {
        &[Hook::Prerouting, Hook::Input]
    } else {
        &[Hook::Prerouting, Hook::Forward]
    };
    for hook in hooks {
        for (_, _, index) in hooked.iter().filter(|(_, at, _)| at == hook) {
            let chain = &table.chains[*index];
            let mut verdict = None;
            'rules: for (number, rule) in chain.rules.iter().enumerate() {
                // nftables makes a reset's rule TCP's alone, before any of
                // its statements: another packet goes on as if it were not
                // there.
                if rule.terms.contains(&Term::Verdict(Verdict::Reset))
                    && packet.protocol != protocols::TCP
                {
                    continue 'rules;
                }
                for term in &rule.terms {
                    match term {
                        Term::Match(test) => {
                            let held =
                                holds(ruleset, rule.line, test, &packet, (world, load, &written))?;
                            // An update puts the value into its set where it
                            // matches, and one with a meter below the meter's
                            // ceiling too: the set's being full is a state
                            // the domain leaves out.
                            if let Match::Update { set, key, meter } = test
                                && let Some(value) = packet.value(*key)
                                && (held || meter.is_some())
                            {
                                written.push((set.clone(), value));
                            }
                            if !held {
                                continue 'rules;
                            }
                        }
                        Term::Statement(Statement::Notrack) => packet.state = states::UNTRACKED,
                        Term::Statement(Statement::MarkByInterface(map)) => {
                            if !map.iter().any(|(name, _)| name == packet.input) {
                                continue 'rules;
                            }
                        }
                        // The write's own test, `meta l4proto tcp`, then the
                        // window it writes, which a later test reads.
                        Term::Statement(Statement::Window(window)) => {
                            if packet.protocol != protocols::TCP {
                                continue 'rules;
                            }
                            packet.window = u128::from(*window);
                        }
                        // A packet of no connection has no mark to read.
                        Term::Statement(Statement::ConnectionMark(bits)) => {
                            if !tracked(packet.state) {
                                continue 'rules;
                            }
                            packet.marked |= bits;
                        }
                        Term::Statement(_) => {}
                        // What the SYN proxy does not take goes on.
                        Term::Verdict(Verdict::Synproxy) if !proxied(&packet) => continue 'rules,
                        Term::Verdict(found) => {
                            verdict = Some((*found, number));
                            break 'rules;
                        }
                    }
                }
            }
            match verdict {
                Some((Verdict::Accept, _)) => {}
                Some((Verdict::Drop, number)) => {
                    return Ok((1, Some((0, *index, Some(number)))));
                }
                Some((Verdict::Synproxy, number)) => {
                    return Ok((2, Some((0, *index, Some(number)))));
                }
                Some((Verdict::Reset, number)) => {
                    return Ok((3, Some((0, *index, Some(number)))));
                }
                // The evaluation refuses a redirect outside a nat chain, and
                // the interpreter walks filter chains alone.
                Some((Verdict::Redirect, _)) => unreachable!("a redirect in a filter chain"),
                None => {
                    if chain.base.map(|base| base.policy) == Some(Policy::Drop) {
                        return Ok((1, Some((0, *index, None))));
                    }
                }
            }
        }
    }
    Ok((0, None))
}

/// Every fate `packet` meets in some state of the world that `start`
/// holds to: the interpreter run in each, the worlds grown by every
/// question a way asks.
fn every_fate(ruleset: &Ruleset, packet: &Packet, load: Load, start: &World) -> BTreeSet<Concrete> {
    let mut fates = BTreeSet::new();
    let mut worlds = vec![start.clone()];
    while let Some(world) = worlds.pop() {
        match interpreted(ruleset, packet, (&world, load)) {
            Ok(fate) => {
                fates.insert(fate);
            }
            Err(Unanswered(question)) => {
                for answer in [false, true] {
                    let mut grown = world.clone();
                    grown.insert(question, answer);
                    worlds.push(grown);
                }
            }
        }
    }
    fates
}

/// The dimensions a rule of the family writes on a packet's way: its state,
/// by `notrack`, and its window.
const WRITTEN: [Dimension; 2] = [Dimension::State, Dimension::Window];

/// The atoms of `atoms` in the dimensions a rule writes on a packet's way,
/// and the class of every packet that came in them: what the evaluation is
/// asked of, once for each.
fn as_it_came(space: &Space, atoms: &[(Dimension, usize)]) -> (Vec<usize>, Class) {
    let came: Vec<(Dimension, usize)> = atoms
        .iter()
        .copied()
        .filter(|(dimension, _)| WRITTEN.contains(dimension))
        .collect();
    let class = came
        .iter()
        .try_fold(space.everything(), |class, (dimension, atom)| {
            class.narrowed(*dimension, &space.only(*dimension, *atom))
        })
        .expect("of its space");
    (came.iter().map(|(_, atom)| *atom).collect(), class)
}

/// The atoms `packet` lies in as it comes, one of each dimension a rule of
/// the family reads.
fn atoms_of(space: &Space, packet: &Packet) -> Vec<(Dimension, usize)> {
    let at = |dimension: Dimension, value: u128| {
        let atom = space
            .covering(dimension, &[Interval::of(value)])
            .iter()
            .next()
            .expect("every value lies in an atom");
        (dimension, atom)
    };
    let (source, target) = if packet.family == families::IPV4 {
        (Dimension::Ipv4Source, Dimension::Ipv4Destination)
    } else {
        (Dimension::Ipv6Source, Dimension::Ipv6Destination)
    };
    let mut atoms = vec![
        (
            Dimension::InputInterface,
            if packet.input.is_empty() {
                NO_INTERFACE
            } else {
                space.interface(packet.input)
            },
        ),
        (
            Dimension::OutputInterface,
            packet
                .output
                .map_or(NO_INTERFACE, |name| space.interface(name)),
        ),
        at(Dimension::Family, packet.family),
        at(Dimension::Protocol, packet.protocol),
        at(source, packet.source),
        at(target, packet.target),
        at(Dimension::DestinationPort, packet.port),
        at(Dimension::State, packet.state),
        at(Dimension::Flags, packet.flags),
        at(Dimension::Window, packet.window),
        at(Dimension::Destination, packet.destination),
        at(Dimension::ReversePath, packet.reverse_path),
        at(Dimension::Source, 1),
        at(Dimension::Fragment, u128::from(packet.fragment)),
        (
            Dimension::SocketUser,
            packet.owner.map_or(NO_SOCKET, |owner| space.account(owner)),
        ),
    ];
    if packet.family == families::IPV6 {
        atoms.push(at(Dimension::HopLimit, packet.hops));
    }
    atoms
}

/// The fates the evaluation gives the packet in `atoms` among `outcomes`,
/// those of every packet that came in its state and with its window, as the
/// interpreter says them: the outcomes whose classes hold it in each
/// dimension no rule writes. A class says a packet as the rules left it, so
/// what a rule writes on the way -- its state, its window -- is fixed as it
/// came before the evaluation, and is the evaluation's to follow, never
/// asked of a class it ends in.
fn symbolic(outcomes: &[Outcome], atoms: &[(Dimension, usize)]) -> BTreeSet<Concrete> {
    outcomes
        .iter()
        .filter(|outcome| {
            atoms
                .iter()
                .filter(|(dimension, _)| !WRITTEN.contains(dimension))
                .all(|(dimension, atom)| outcome.class.atoms(*dimension).contains(*atom))
        })
        .map(|outcome| match &outcome.fate {
            Fate::Accepted => (0, None),
            Fate::Dropped(place) => (1, Some((place.table, place.chain, place.rule))),
            Fate::Proxied(place) => (2, Some((place.table, place.chain, place.rule))),
            Fate::Reset(place) => (3, Some((place.table, place.chain, place.rule))),
        })
        .collect()
}

/// The boundaries of the domain's values, so that each is an atom of its
/// own whatever the ruleset names.
fn domain() -> Boundaries {
    let mut intervals = Vec::new();
    for text in ["10.0.0.1", "192.0.2.1", "8.8.8.8", "10.0.0.9"] {
        for dimension in [
            Dimension::Ipv4Source,
            Dimension::Ipv4Destination,
            Dimension::Ipv6Source,
            Dimension::Ipv6Destination,
        ] {
            intervals.push((dimension, Interval::of(address(text))));
        }
    }
    for hops in [1, 255] {
        intervals.push((Dimension::HopLimit, Interval::of(hops)));
    }
    for port in [22, 53] {
        intervals.push((Dimension::DestinationPort, Interval::of(port)));
    }
    for protocol in [protocols::TCP, protocols::UDP] {
        intervals.push((Dimension::Protocol, Interval::of(protocol)));
    }
    Boundaries {
        accounts: Vec::new(),
        names: vec![A.to_owned(), B.to_owned()],
        intervals,
    }
}

/// How the set of interfaces `t`, changed at run time, is taken: as able
/// to hold any interface, or bounded as a link joined at run time is
/// (`Additions::Joined`) -- never `b`, a name of the plan's, nor none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bound {
    Unbounded,
    Joined,
}

impl Bound {
    /// The bounds the evaluation is given.
    fn additions(self) -> Vec<(&'static str, Additions)> {
        match self {
            Self::Unbounded => Vec::new(),
            Self::Joined => vec![("t", Additions::Joined(vec![B.to_owned()]))],
        }
    }

    /// The world the interpreter starts from: where `t` is bounded, every
    /// state of it holds any subset of what the bound lets it hold and
    /// nothing else -- not `b`, and not none, the way out of a packet to
    /// the machine.
    fn start(self) -> World {
        match self {
            Self::Unbounded => World::new(),
            Self::Joined => {
                World::from([(Question::Named(B), false), (Question::Named(""), false)])
            }
        }
    }
}

/// The first packet whose fates in the worlds the interpreter runs
/// `interpreted` in, `bound` holding them, differ from those the
/// evaluation of `evaluated` gives the classes that hold it, under either
/// load; `None` where every packet meets the same fates both ways.
fn differing(evaluated: &str, interpreted: &str, bound: Bound) -> Option<String> {
    let ruleset = rules::read(evaluated).expect("the family reads");
    let interpreted = rules::read(interpreted).expect("the family reads");
    let evaluation = Evaluation::new(
        &ruleset,
        &[] as &[(&str, Included<'_>)],
        &bound.additions(),
        &domain(),
    )
    .expect("the family is modelled");
    let space = evaluation.space();
    let packets = packets();
    for load in [Load::Any, Load::Within] {
        // The outcomes of the packets of each state and window as they
        // came, evaluated once.
        let mut arrived: BTreeMap<Vec<usize>, Vec<Outcome>> = BTreeMap::new();
        for packet in &packets {
            let concrete = every_fate(&interpreted, packet, load, &bound.start());
            let atoms = atoms_of(space, packet);
            let (came, class) = as_it_came(space, &atoms);
            let outcomes = arrived
                .entry(came)
                .or_insert_with(|| evaluation.arriving(&class, load).expect("of its space"));
            let found = symbolic(outcomes, &atoms);
            if found != concrete {
                // Each of the evaluation's outcomes that holds the packet,
                // with what its path assumed and wrote: where they part.
                let ways: Vec<String> = outcomes
                    .iter()
                    .filter(|outcome| !symbolic(std::slice::from_ref(*outcome), &atoms).is_empty())
                    .map(|outcome| {
                        format!(
                            "{} assuming {:?} having written {:?}",
                            evaluation.decision(outcome),
                            evaluation.assumed(&outcome.trail),
                            outcome.trail.written
                        )
                    })
                    .collect();
                return Some(format!(
                    "{packet:?} under {load:?}: the evaluation {found:?}, the interpreter \
                     {concrete:?}; its ways {ways:?}"
                ));
            }
        }
    }
    None
}

/// Every packet's fates in every world, against the evaluation's for the
/// classes that hold it: the same set, under each load.
fn agree(text: &str) -> Result<(), TestCaseError> {
    agree_bounded(text, Bound::Unbounded)
}

/// The same, with `t` taken as `bound` says.
fn agree_bounded(text: &str, bound: Bound) -> Result<(), TestCaseError> {
    match differing(text, text, bound) {
        None => Ok(()),
        Some(difference) => Err(TestCaseError::fail(format!("{difference} in\n{text}"))),
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-FIREWALL-2. Technique: property, exhaustive (every
    /// packet of the domain in every state of the world, for each ruleset
    /// generated). Oracle: specification (the kernel's first-match
    /// semantics, interpreted packet by packet).
    #[test]
    fn every_fate_a_packet_can_meet_is_the_evaluation_s_and_no_other(
        early in prop::collection::vec(0..EARLY.len(), 0..4),
        input in prop::collection::vec(0..RULES.len(), 0..8),
        forward in prop::collection::vec(0..RULES.len(), 0..6),
        policies in (any::<bool>(), any::<bool>()),
    ) {
        agree(&ruleset(&early, &input, &forward, policies))?;
    }

    /// Verifies: REQ-FIREWALL-2, REQ-FIREWALL-158. Technique: property,
    /// exhaustive (every packet of the domain in every state of the world
    /// the bound of `t` allows, for each ruleset generated). Oracle:
    /// specification (a set a link joined at run time may enter holds any
    /// subset of what the bound lets in and nothing else, interpreted
    /// packet by packet).
    #[test]
    fn every_fate_under_a_bounded_set_is_the_evaluation_s_and_no_other(
        early in prop::collection::vec(0..EARLY.len(), 0..4),
        input in prop::collection::vec(0..RULES.len(), 0..8),
        forward in prop::collection::vec(0..RULES.len(), 0..6),
        policies in (any::<bool>(), any::<bool>()),
    ) {
        agree_bounded(&ruleset(&early, &input, &forward, policies), Bound::Joined)?;
    }
}

/// Verifies: REQ-FIREWALL-2. Technique: exhaustive, every rule of the
/// family alone in each chain. Oracle: specification (the interpreter).
#[test]
fn each_rule_of_the_family_alone_meets_the_interpreter() {
    for rule in 0..RULES.len() {
        for policies in [(false, false), (true, true)] {
            agree(&ruleset(&[], &[rule], &[rule], policies)).expect("agrees");
        }
    }
    for rule in 0..EARLY.len() {
        agree(&ruleset(&[rule], &[5, 0], &[16], (false, true))).expect("agrees");
    }
}

/// Verifies: REQ-FIREWALL-2, REQ-FIREWALL-215. Technique: boundary, a write
/// of the window that no TCP segment reaches -- every one accepted before
/// it -- and one that every TCP segment does. Oracle: specification (the
/// interpreter: what is not TCP passes the write as it came).
#[test]
fn a_write_no_tcp_segment_reaches_leaves_what_reaches_it_as_it_came() {
    assert_eq!(RULES[15], "meta l4proto { tcp, udp } counter accept");
    assert_eq!(RULES[39], "tcp window set 1");
    assert_eq!(RULES[31], "tcp window 0 drop");
    for input in [[15, 39, 31], [39, 15, 31]] {
        agree(&ruleset(&[], &input, &[], (true, true))).expect("agrees");
    }
}

/// Verifies: REQ-FIREWALL-2. Technique: state transition, a set filled at
/// run time asked of the same address again on one path, the test turned
/// or not. Oracle: specification (the interpreter:
/// a set holds an address or not, the same at every rule of a packet's
/// way).
#[test]
fn a_set_asked_again_on_one_path_answers_as_it_did() {
    assert_eq!(RULES[2], "ip saddr @s drop");
    assert_eq!(RULES[3], "ip saddr != @s accept");
    for input in [[2, 3], [3, 2], [2, 2], [3, 3]] {
        agree(&ruleset(&[], &input, &[], (false, true))).expect("agrees");
    }
    // The set the output hook alone writes, asked so on an arriving
    // packet's way, beside the other.
    assert_eq!(RULES[49], "ip saddr @w drop");
    assert_eq!(RULES[50], "ip saddr != @w accept");
    for input in [[49, 50], [50, 49], [2, 50], [49, 3]] {
        agree(&ruleset(&[], &input, &[], (false, true))).expect("agrees");
    }
}

/// Verifies: REQ-FIREWALL-2. Technique: state transition, the connection's
/// mark set and asked again on one path, set past a limit alone, and a
/// reset of TCP beside what goes on. Oracle: specification (the
/// interpreter: a bit a rule set reads set after it, one earlier packets
/// left reads alike at every test, one set past a limit alone is clear
/// below the limits).
#[test]
fn a_connection_s_mark_set_on_a_path_is_read_so_after_it() {
    assert_eq!(RULES[43], "ct mark set ct mark | 0x1");
    for input in [
        vec![43, 42],
        vec![42, 43, 42],
        vec![44, 43, 44, 42],
        vec![45, 46, 51, 44],
        vec![48, 42, 47],
    ] {
        agree(&ruleset(&[], &input, &input, (false, true))).expect("agrees");
    }
}

/// Verifies: REQ-FIREWALL-2. Technique: mutation of the oracle's input, a
/// reset gone from after its rule's statement, a reset made a drop, a test
/// of the mark moved to another bit, a bit set before a limit in place of
/// past it. Oracle: the comparison itself, which must tell each apart.
#[test]
fn the_comparison_tells_a_ruleset_of_marks_and_resets_from_its_mutants() {
    let original = ruleset(&[], &[45, 46, 48, 42, 47, 49, 5], &[], (false, false));
    for (from, to) in [
        // The reset gone: its statement done for UDP too.
        (
            "meta l4proto { tcp, udp } th dport 53 ct mark set ct mark | 0x1 reject with tcp reset",
            "meta l4proto { tcp, udp } th dport 53 ct mark set ct mark | 0x1",
        ),
        ("tcp dport 22 reject with tcp reset", "tcp dport 22 drop"),
        // The test moved to a bit set past a limit alone: never set below
        // the limits. (Turning the value of a bit earlier packets may have
        // left set changes no fate: both answers are followed.)
        ("ct mark & 0x1 == 0x1 drop", "ct mark & 0x4 == 0x4 drop"),
        (
            "limit rate over 10/second ct mark set ct mark | 0x4 drop",
            "ct mark set ct mark | 0x4 limit rate over 10/second drop",
        ),
    ] {
        let mutant = original.replace(from, to);
        assert_ne!(mutant, original, "{from}");
        assert!(
            differing(&original, &mutant, Bound::Unbounded).is_some(),
            "no packet tells apart\n{original}\nfrom\n{mutant}"
        );
    }
    assert_eq!(differing(&original, &original, Bound::Unbounded), None);
}

/// Verifies: REQ-FIREWALL-2, decision 0465. Technique: state transition,
/// a set a rule writes on the packet's own way asked before the write and
/// after it, the test turned or not, a reset of what the set holds among
/// them; on the input and the forward hook. Oracle: specification (the
/// interpreter: the set holds what the rule put into it from there on).
#[test]
fn a_set_a_rule_writes_holds_what_it_wrote_from_there_on() {
    assert_eq!(RULES[55], "update @s { ip saddr } counter");
    assert_eq!(RULES[47], "tcp dport 22 reject with tcp reset");
    assert_eq!(RULES[56], "ip saddr @s reject with tcp reset");
    // The forward chain's rules are drawn from those without the SYN
    // proxy, one fewer before these.
    let crossing = |rule: usize| rule - 1;
    for input in [
        [55, 2, 3],
        [55, 3, 2],
        [3, 55, 2],
        [2, 55, 3],
        [55, 47, 2],
        [56, 55, 56],
    ] {
        let forward = [crossing(55), crossing(56), 3];
        agree(&ruleset(&[], &input, &forward, (false, true))).expect("agrees");
    }
}

/// Verifies: REQ-FIREWALL-2. Technique: equivalence classes, rules a
/// chain's earlier rules split into many paths before they reach them --
/// by address, by port, by a set asked and its negation -- each test after
/// asked by every path the same, as it is found once and kept for the
/// rest. Oracle: specification (the interpreter, packet by packet).
#[test]
fn a_rule_many_paths_reach_answers_each_as_it_would_alone() {
    assert_eq!(RULES[14], "ip daddr 8.8.8.0/24 drop");
    assert_eq!(RULES[3], "ip saddr != @s accept");
    for (input, forward) in [
        (&[14, 7, 1, 3, 2, 16, 25, 4][..], &[14, 16, 34, 38][..]),
        (&[3, 14, 7, 20, 2, 13, 24, 8][..], &[7, 14, 3, 2, 17][..]),
    ] {
        agree(&ruleset(&[4, 1], input, forward, (false, true))).expect("agrees");
    }
}

/// Verifies: REQ-FIREWALL-2. Technique: mutation of the oracle's input,
/// one rule changed, removed or moved. Oracle: the comparison itself, which
/// must tell each apart: a comparison that passed whatever it was given
/// would prove nothing.
#[test]
fn the_comparison_tells_a_ruleset_from_its_mutants() {
    let original = ruleset(&[1], &[5, 11, 9, 1, 21], &[5, 2, 16], (false, false));
    for mutant in [
        // A verdict turned.
        ruleset(&[1], &[5, 11, 9, 0, 21], &[5, 2, 16], (false, false)),
        // A rule gone.
        ruleset(&[1], &[5, 9, 1, 21], &[5, 2, 16], (false, false)),
        // Two rules swapped.
        ruleset(&[1], &[5, 11, 1, 9, 21], &[5, 2, 16], (false, false)),
        // The input policy turned: what no rule decides there, UDP, is
        // accepted.
        ruleset(&[1], &[5, 11, 9, 1, 21], &[5, 2, 16], (true, false)),
        // An early rule gone.
        ruleset(&[], &[5, 11, 9, 1, 21], &[5, 2, 16], (false, false)),
    ] {
        assert!(
            differing(&original, &mutant, Bound::Unbounded).is_some(),
            "no packet tells apart\n{original}\nfrom\n{mutant}"
        );
    }
    assert_eq!(differing(&original, &original, Bound::Unbounded), None);
}

/// Verifies: REQ-FIREWALL-2, REQ-FIREWALL-158. Technique: exhaustive,
/// every rule of the family that asks the bounded set `t`, alone in each
/// chain; and the bound the interpreter holds `t` to widened, which the
/// comparison must tell apart. Oracle: specification (the interpreter's
/// worlds of the bound).
#[test]
fn a_bounded_set_s_rules_meet_the_interpreter_and_a_wider_bound_does_not() {
    // Where `rule` is among the rules of each chain: the input chain's
    // all of them, the forward chain's all but the SYN proxy's.
    let at = |rule: &str| {
        let input = RULES.iter().position(|known| *known == rule);
        let forward = RULES
            .iter()
            .filter(|known| !known.contains("synproxy"))
            .position(|known| *known == rule);
        input.zip(forward).expect("a rule of both chains")
    };
    let asking: Vec<&str> = RULES
        .iter()
        .copied()
        .filter(|rule| rule.contains("@t "))
        .collect();
    assert_eq!(asking.len(), 2, "{asking:?}");
    for rule in &asking {
        let (input, forward) = at(rule);
        for policies in [(false, false), (true, true)] {
            agree_bounded(&ruleset(&[], &[input], &[forward], policies), Bound::Joined)
                .expect("agrees");
        }
    }
    let early = (0..EARLY.len())
        .find(|rule| EARLY[*rule].contains("@t "))
        .expect("an early rule asks t");
    agree_bounded(
        &ruleset(&[early], &[5, 0], &[16], (false, true)),
        Bound::Joined,
    )
    .expect("agrees");
    // Evaluated as able to hold anything, the interpreter holding it to the
    // bound: the evaluation finds fates no world of the bound has -- a
    // packet to the machine, which leaves by none, and one crossing to b,
    // the plan's, each taken as perhaps in the set.
    let (input, forward) = at("oifname != @t accept");
    let text = ruleset(&[], &[input], &[forward], (false, false));
    let read = rules::read(&text).expect("the family reads");
    let evaluation = Evaluation::new(
        &read,
        &[] as &[(&str, Included<'_>)],
        &Bound::Unbounded.additions(),
        &domain(),
    )
    .expect("the family is modelled");
    let space = evaluation.space();
    // The outcomes of the packets of each state and window as they came,
    // evaluated once.
    let mut arrived: BTreeMap<Vec<usize>, Vec<Outcome>> = BTreeMap::new();
    for local in [true, false] {
        assert!(
            packets()
                .iter()
                .filter(|packet| packet.output.is_none() == local)
                .any(|packet| {
                    let atoms = atoms_of(space, packet);
                    let (came, class) = as_it_came(space, &atoms);
                    let outcomes = arrived.entry(came).or_insert_with(|| {
                        evaluation
                            .arriving(&class, Load::Any)
                            .expect("of its space")
                    });
                    every_fate(&read, packet, Load::Any, &Bound::Joined.start())
                        != symbolic(outcomes, &atoms)
                }),
            "{text}"
        );
    }
    assert_eq!(differing(&text, &text, Bound::Joined), None, "{text}");
}

/// The rules the output hook's chain of a ruleset of what the machine sends
/// draws from: the owner of the socket, by itself, negated and in a set,
/// beside the way out, the destination, the port and the connection, a
/// set filled at run time and the fixed one, a limit and a statement alone,
/// the connection's mark and a reset.
const SENT: &[&str] = &[
    "meta skuid \"u\" accept",
    "meta skuid != \"u\" drop",
    "meta skuid { \"u\", \"v\" } oifname \"b\" drop",
    "oifname \"a\" udp dport 53 drop",
    "meta skuid \"u\" oifname { \"b\" } ip daddr { 8.8.8.8 } meta l4proto { tcp, udp } th dport 53 accept",
    "meta skuid \"u\" meta l4proto { tcp, udp } th dport 53 counter drop",
    "iifname \"a\" drop",
    "iifname != \"a\" tcp dport 22 accept",
    "ip daddr @s drop",
    "ct state established accept",
    "ct state new limit rate over 1/second drop",
    "fib daddr type local accept",
    "ip daddr @k drop",
    "meta skuid \"v\" log prefix \"seen \" level warn",
    "meta skuid != { \"u\", \"v\" } accept",
    "tcp flags & (syn|ack) == syn|ack drop",
    "tcp flags & (syn|ack) == ack meta skuid \"u\" accept",
    "ct state new ct mark set ct mark | 0x1",
    "ct mark & 0x1 == 0x1 reject with tcp reset",
    "ct mark & 0x3 == 0x0 accept",
];

/// The rules the output hook's chain before the connection tracker draws
/// from: no connection's field, and `notrack`.
const SENT_EARLY: &[&str] = &[
    "oifname \"a\" udp dport 53 notrack",
    "ip daddr @k drop",
    "meta skuid \"v\" drop",
];

/// The rules the postrouting hook's chain draws from.
const LEAVING: &[&str] = &[
    "oifname \"b\" ct state untracked drop",
    "meta skuid \"u\" tcp dport 22 drop",
    "oifname \"a\" accept",
    "ip daddr @s accept",
];

/// A ruleset of what the machine sends: an output chain before the
/// connection tracker, one after it, and a postrouting chain, each with
/// the rules `early`, `output` and `leaving` pick, and the policies
/// `policies` says of the last two -- beside an input chain no packet the
/// machine sends meets.
fn sending_ruleset(
    early: &[usize],
    output: &[usize],
    leaving: &[usize],
    policies: (bool, bool),
) -> String {
    let written = |rules: &[usize], from: &[&str]| -> String {
        rules
            .iter()
            .flat_map(|rule| ["\t\t", from[rule % from.len()], "\n"])
            .collect()
    };
    let policy = |accept: bool| if accept { "accept" } else { "drop" };
    format!(
        "flush ruleset\n\ntable inet atomos {{\n\tset s {{\n\t\ttype ipv4_addr\n\t}}\n\
         \tset k {{\n\t\ttype ipv4_addr\n\t\tflags constant\n\t\telements = {{ 10.0.0.9 }}\n\t}}\n\
         \tchain input {{\n\t\ttype filter hook input priority filter; policy drop;\n\t\tmeta skuid \"u\" accept\n\t}}\n\
         \tchain early_output {{\n\t\ttype filter hook output priority raw; policy accept;\n{}\t}}\n\
         \tchain output {{\n\t\ttype filter hook output priority filter; policy {};\n{}\t}}\n\
         \tchain leaving {{\n\t\ttype filter hook postrouting priority srcnat; policy {};\n{}\t}}\n}}\n",
        written(early, SENT_EARLY),
        policy(policies.0),
        written(output, SENT),
        policy(policies.1),
        written(leaving, LEAVING),
    )
}

/// Every packet the machine sends of the domain: from each account's
/// socket and from none, out by each way, to the machine itself or beyond.
fn sent_packets() -> Vec<Packet> {
    let mut all = Vec::new();
    for owner in [None, Some("u"), Some("v"), Some("w")] {
        for output in [A, B, UNNAMED] {
            for protocol in [protocols::TCP, protocols::UDP] {
                for (target, destination) in [(address("8.8.8.8"), 4), (address("10.0.0.9"), 0)] {
                    for port in [22, 53] {
                        for state in [states::NEW, states::ESTABLISHED, states::INVALID] {
                            all.push(Packet {
                                family: families::IPV4,
                                // IPv4's: no hop limit is read.
                                hops: 0,
                                input: "",
                                output: Some(output),
                                protocol,
                                source: address("10.0.0.1"),
                                target,
                                port,
                                state,
                                flags: 16,
                                // A bare ACK's: none (the base's packets').
                                window: 0,
                                destination,
                                reverse_path: 0,
                                fragment: false,
                                owner,
                                marked: 0,
                            });
                        }
                    }
                }
            }
        }
    }
    all
}

/// The first packet the machine sends whose fates in the interpreter's
/// worlds differ from those `sending` gives the classes that hold it,
/// under either load; `None` where every one meets the same fates both
/// ways.
fn differing_sent(evaluated: &str, interpreted: &str) -> Option<String> {
    let ruleset = rules::read(evaluated).expect("the family reads");
    let interpreted = rules::read(interpreted).expect("the family reads");
    let evaluation = Evaluation::new(&ruleset, &[] as &[(&str, Included<'_>)], &[], &domain())
        .expect("the family is modelled");
    let space = evaluation.space();
    for load in [Load::Any, Load::Within] {
        // The outcomes of the packets of each state and window as they
        // were sent, evaluated once.
        let mut sent: BTreeMap<Vec<usize>, Vec<Outcome>> = BTreeMap::new();
        for packet in &sent_packets() {
            let concrete = every_fate(&interpreted, packet, load, &World::new());
            let atoms = atoms_of(space, packet);
            let (came, class) = as_it_came(space, &atoms);
            let outcomes = sent
                .entry(came)
                .or_insert_with(|| evaluation.sending(&class, load).expect("of its space"));
            let found = symbolic(outcomes, &atoms);
            if found != concrete {
                return Some(format!(
                    "{packet:?} under {load:?}: the evaluation {found:?}, the interpreter {concrete:?}"
                ));
            }
        }
    }
    None
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-FIREWALL-2. Technique: property, exhaustive (every
    /// packet the machine sends of the domain, from every socket's owner
    /// and none, in every state of the world, for each ruleset generated).
    /// Oracle: specification (the kernel's first-match semantics on the
    /// output and postrouting hooks, `meta skuid` ending the rule where no
    /// process's socket sent the packet, interpreted packet by packet).
    #[test]
    fn every_fate_a_packet_the_machine_sends_can_meet_is_the_evaluation_s(
        early in prop::collection::vec(0..SENT_EARLY.len(), 0..3),
        output in prop::collection::vec(0..SENT.len(), 0..7),
        leaving in prop::collection::vec(0..LEAVING.len(), 0..3),
        policies in (any::<bool>(), any::<bool>()),
    ) {
        let text = sending_ruleset(&early, &output, &leaving, policies);
        if let Some(difference) = differing_sent(&text, &text) {
            return Err(TestCaseError::fail(format!("{difference} in\n{text}")));
        }
    }
}

/// Verifies: REQ-FIREWALL-2. Technique: exhaustive, every rule of the
/// family of what the machine sends alone in its chain, each policy.
/// Oracle: specification (the interpreter).
#[test]
fn each_rule_of_what_the_machine_sends_alone_meets_the_interpreter() {
    for rule in 0..SENT.len() {
        for policies in [(false, false), (true, true)] {
            let text = sending_ruleset(&[], &[rule], &[], policies);
            assert_eq!(differing_sent(&text, &text), None, "{text}");
        }
    }
    for rule in 0..SENT_EARLY.len() {
        let text = sending_ruleset(&[rule], &[], &[0], (true, true));
        assert_eq!(differing_sent(&text, &text), None, "{text}");
    }
    for rule in 0..LEAVING.len() {
        let text = sending_ruleset(&[], &[], &[rule], (true, false));
        assert_eq!(differing_sent(&text, &text), None, "{text}");
    }
}

/// The TCP flags of the answer to a connection's first packet, `syn|ack`,
/// and of one on its connection, `ack`.
const ANSWERS: [u128; 2] = [0b1_0010, 0b1_0000];

/// The first refusal of `class`'s answers as V2's way back named it when it
/// walked each answer alone, in order -- the answer to the first packet,
/// then one on its connection --: which answer, the rule that decided it,
/// and its packet. The oracle of the walk in one class, and only that.
fn refused_apart(evaluation: &Evaluation, class: &Class) -> Option<(usize, String, String)> {
    let space = evaluation.space();
    ANSWERS.iter().enumerate().find_map(|(index, flags)| {
        let alone = class
            .clone()
            .narrowed(
                Dimension::Flags,
                &space.covering(Dimension::Flags, &[Interval::of(*flags)]),
            )
            .expect("of its space");
        let outcomes = evaluation
            .sending(&alone, Load::Within)
            .expect("of its space");
        let refused = outcomes
            .iter()
            .find(|outcome| outcome.fate != Fate::Accepted)?;
        Some((
            index,
            evaluation.decision(refused).to_string(),
            refused.class.packet(space).to_string(),
        ))
    })
}

/// The same, walked as the way back walks it now: every answer in one
/// class, named by [`proof::first_refused`].
fn refused_together(evaluation: &Evaluation, class: &Class) -> Option<(usize, String, String)> {
    let space = evaluation.space();
    let parts: Vec<Atoms> = ANSWERS
        .iter()
        .map(|flags| space.covering(Dimension::Flags, &[Interval::of(*flags)]))
        .collect();
    let flags: Vec<Interval> = ANSWERS.iter().map(|flags| Interval::of(*flags)).collect();
    let together = class
        .clone()
        .narrowed(Dimension::Flags, &space.covering(Dimension::Flags, &flags))
        .expect("of its space");
    let outcomes = evaluation
        .sending(&together, Load::Within)
        .expect("of its space");
    let (index, refused, held) =
        proof::first_refused(&outcomes, Dimension::Flags, &parts).expect("of its space")?;
    Some((
        index,
        evaluation.decision(refused).to_string(),
        held.packet(space).to_string(),
    ))
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-FIREWALL-2. Technique: property (rulesets generated
    /// from the family of what the machine sends, among them rules that
    /// tell the answer to a first packet from one on its connection by its
    /// flags), against the walk it replaced. Oracle: equivalence -- the
    /// answers walked in one class name the same answer, the same rule
    /// and the same packet as each answer walked alone, in order, or
    /// neither does (decision 0309).
    #[test]
    fn the_answers_walked_in_one_class_are_refused_as_each_walked_alone(
        early in prop::collection::vec(0..SENT_EARLY.len(), 0..3),
        output in prop::collection::vec(0..SENT.len(), 0..7),
        leaving in prop::collection::vec(0..LEAVING.len(), 0..3),
        policies in (any::<bool>(), any::<bool>()),
    ) {
        let text = sending_ruleset(&early, &output, &leaving, policies);
        let ruleset = rules::read(&text).expect("the family reads");
        let mut bounds = domain();
        for flags in ANSWERS {
            bounds.intervals.push((Dimension::Flags, Interval::of(flags)));
        }
        let evaluation = Evaluation::new(&ruleset, &[] as &[(&str, Included<'_>)], &[], &bounds)
            .expect("the family is modelled");
        let space = evaluation.space();
        let class = space
            .everything()
            .narrowed(
                Dimension::Protocol,
                &space.covering(Dimension::Protocol, &[Interval::of(protocols::TCP)]),
            )
            .expect("of its space");
        prop_assert_eq!(
            refused_together(&evaluation, &class),
            refused_apart(&evaluation, &class),
            "{}",
            text
        );
    }
}

/// Verifies: REQ-FIREWALL-2. Technique: mutation of the oracle's input,
/// the owner a rule names changed, its test turned, and the rule gone.
/// Oracle: the comparison itself, which must tell each apart.
#[test]
fn the_comparison_of_what_the_machine_sends_tells_a_ruleset_from_its_mutants() {
    let original = sending_ruleset(&[2], &[4, 5, 9], &[1], (true, true));
    let mutants = [
        sending_ruleset(&[2], &[4, 5, 9], &[1], (true, false)),
        sending_ruleset(&[2], &[5, 9], &[1], (true, true)),
        sending_ruleset(&[], &[4, 5, 9], &[1], (true, true)),
        original.replace(
            "meta skuid \"u\" meta l4proto",
            "meta skuid \"v\" meta l4proto",
        ),
        original.replace(
            "meta skuid \"u\" meta l4proto",
            "meta skuid != \"u\" meta l4proto",
        ),
    ];
    for mutant in mutants {
        assert_ne!(mutant, original);
        assert!(
            differing_sent(&original, &mutant).is_some(),
            "no packet tells apart\n{original}\nfrom\n{mutant}"
        );
    }
    assert_eq!(differing_sent(&original, &original), None);
}

/// The interfaces a marking ruleset's rules name.
const MARKED_BY: [&str; 3] = ["a", "b", "c"];

/// Every way out a packet the machine sends may take in a marking
/// ruleset's space: the loopback, each name, and one no name is.
const EVERY_WAY_OUT: [&str; 5] = ["lo", "a", "b", "c", UNNAMED];

/// The marks a marking ruleset's rules set: few, so that rules of both
/// hooks often set one.
const MARKS: [u32; 4] = [1, 2, 3, 7];

/// A rule that sets a mark, `MARKS`' at the second place: on every
/// packet, or, `Some(on)`, on what leaves by `MARKED_BY`'s at `on`.
type Marking = (Option<usize>, usize);

/// A ruleset of what the machine sends that marks it on two hooks: a
/// chain of type `route` on the output hook with the marks of `route`, a
/// filter chain after it that drops what leaves by each interface of
/// `dropped`, and a postrouting chain with the marks of `leaving`.
fn marking_ruleset(route: &[Marking], dropped: &[usize], leaving: &[Marking]) -> String {
    let marking = |rules: &[Marking]| -> String {
        let mut written = String::new();
        for (on, mark) in rules {
            written.push_str("\t\t");
            if let Some(on) = on {
                write!(written, "oifname \"{}\" ", MARKED_BY[*on]).expect("a string takes it");
            }
            writeln!(written, "meta mark set {}", MARKS[*mark]).expect("a string takes it");
        }
        written
    };
    let mut dropping = String::new();
    for on in dropped {
        writeln!(dropping, "\t\toifname \"{}\" drop", MARKED_BY[*on]).expect("a string takes it");
    }
    format!(
        "flush ruleset\n\ntable inet atomos {{\n\
         \tchain sent {{\n\t\ttype route hook output priority -150; policy accept;\n{}\t}}\n\
         \tchain filtered {{\n\t\ttype filter hook output priority 0; policy accept;\n{}\t}}\n\
         \tchain leaving {{\n\t\ttype filter hook postrouting priority 100; policy accept;\n{}\t}}\n}}\n",
        marking(route),
        dropping,
        marking(leaving),
    )
}

/// One way a packet the machine sends goes: the rule of the filter chain
/// that dropped it, or `None` where it left, the interface it leaves by,
/// and its mark at the end -- by name and number, or by their atoms.
type MarkedWay<I, M> = (Option<usize>, I, M);

/// Every way a packet the machine sends, leaving by `out` with the mark
/// `mark`, may go through the marking ruleset of `route`, `dropped` and
/// `leaving`, worked out by hand: the route chain's marks, the last rule
/// that holds for it setting its own; then, where that chain sets a mark
/// at all, the packet routed again, leaving by any interface; then the
/// filter chain's first drop that holds, or the postrouting chain's marks
/// the same way as the route chain's.
fn marked_by_hand(
    (route, dropped, leaving): (&[Marking], &[usize], &[Marking]),
    out: &'static str,
    mark: u128,
) -> Vec<MarkedWay<&'static str, u128>> {
    let set = |rules: &[Marking], out: &str, mark: u128| {
        rules
            .iter()
            .rfind(|(on, _)| on.is_none_or(|on| MARKED_BY[on] == out))
            .map_or(mark, |(_, set)| u128::from(MARKS[*set]))
    };
    let mark = set(route, out, mark);
    let ways: &[&'static str] = if route.is_empty() {
        &[out]
    } else {
        &EVERY_WAY_OUT
    };
    ways.iter()
        .map(
            |out| match dropped.iter().position(|on| MARKED_BY[*on] == *out) {
                Some(rule) => (Some(rule), *out, mark),
                None => (None, *out, set(leaving, out, mark)),
            },
        )
        .collect()
}

/// The first packet the machine sends -- leaving by each way, with a mark
/// of each atom of the mark -- whose ways through the evaluation of
/// `evaluated` differ from those worked out by hand from `by_hand`; `None`
/// where every one goes the same ways.
fn differing_marks(evaluated: &str, by_hand: (&[Marking], &[usize], &[Marking])) -> Option<String> {
    let ruleset = rules::read(evaluated).expect("the family reads");
    let boundaries = Boundaries {
        names: MARKED_BY.map(str::to_owned).to_vec(),
        ..Boundaries::default()
    };
    let evaluation = Evaluation::new(&ruleset, &[] as &[(&str, Included<'_>)], &[], &boundaries)
        .expect("the family is modelled");
    let space = evaluation.space();
    let atom_of = |mark: u128| {
        space
            .covering(Dimension::Mark, &[Interval::of(mark)])
            .iter()
            .next()
            .expect("every mark lies in an atom")
    };
    for out in EVERY_WAY_OUT {
        for atom in 0..space.size(Dimension::Mark) {
            let mark = space.interval(Dimension::Mark, atom).first;
            let class = space
                .everything()
                .narrowed(
                    Dimension::OutputInterface,
                    &space.only(Dimension::OutputInterface, space.interface(out)),
                )
                .and_then(|class| {
                    class.narrowed(Dimension::Mark, &space.only(Dimension::Mark, atom))
                })
                .expect("of one space");
            let mut found: BTreeSet<MarkedWay<usize, usize>> = BTreeSet::new();
            for outcome in evaluation.sending(&class, Load::Any).expect("of its space") {
                let dropped = match &outcome.fate {
                    Fate::Accepted => None,
                    Fate::Dropped(Place {
                        table: 0,
                        chain: 1,
                        rule: Some(rule),
                    }) => Some(*rule),
                    other => return Some(format!("leaving by {out} marked {mark}: {other:?}")),
                };
                for leaving in outcome.class.atoms(Dimension::OutputInterface).iter() {
                    for marked in outcome.class.atoms(Dimension::Mark).iter() {
                        found.insert((dropped, leaving, marked));
                    }
                }
            }
            let worked: BTreeSet<MarkedWay<usize, usize>> = marked_by_hand(by_hand, out, mark)
                .into_iter()
                .map(|(dropped, leaving, marked)| {
                    (dropped, space.interface(leaving), atom_of(marked))
                })
                .collect();
            if found != worked {
                return Some(format!(
                    "leaving by {out} marked {mark}: the evaluation {found:?}, by hand {worked:?}"
                ));
            }
        }
    }
    None
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-FIREWALL-2. Technique: property, exhaustive (every
    /// way out and every atom of the mark of a packet the machine sends,
    /// for each ruleset generated: random marks set on the route chain of
    /// the output hook and on the postrouting hook, the same mark often on
    /// both, beside random drops between them). Oracle: specification (the
    /// kernel's order on the way out, a route chain that sets a mark
    /// routing the packet again, the last mark set the one it leaves with:
    /// worked out by hand, packet by packet, sharing nothing with the
    /// evaluation but the ruleset's text).
    #[test]
    fn every_way_a_packet_the_machine_marks_goes_is_the_one_worked_out_by_hand(
        route in prop::collection::vec(
            (prop::option::of(0..MARKED_BY.len()), 0..MARKS.len()),
            0..4,
        ),
        dropped in prop::collection::vec(0..MARKED_BY.len(), 0..3),
        leaving in prop::collection::vec(
            (prop::option::of(0..MARKED_BY.len()), 0..MARKS.len()),
            0..4,
        ),
    ) {
        let text = marking_ruleset(&route, &dropped, &leaving);
        if let Some(difference) = differing_marks(&text, (&route, &dropped, &leaving)) {
            return Err(TestCaseError::fail(format!("{difference} in\n{text}")));
        }
    }
}

/// Verifies: REQ-FIREWALL-2. Technique: mutation of the oracle's input,
/// the route chain's mark changed or gone, a drop gone, the postrouting
/// chain's last mark gone. Oracle: the comparison itself, which must tell
/// each apart.
#[test]
fn the_comparison_of_marks_tells_a_ruleset_from_its_mutants() {
    let route: &[Marking] = &[(Some(0), 0)];
    let dropped: &[usize] = &[1];
    let leaving: &[Marking] = &[(Some(2), 1), (None, 3)];
    let text = marking_ruleset(route, dropped, leaving);
    assert_eq!(differing_marks(&text, (route, dropped, leaving)), None);
    let mutants: [(&[Marking], &[usize], &[Marking]); 4] = [
        (&[(Some(0), 2)], dropped, leaving),
        (&[], dropped, leaving),
        (route, &[], leaving),
        (route, dropped, &[(Some(2), 1)]),
    ];
    for mutant in mutants {
        assert!(
            differing_marks(&text, mutant).is_some(),
            "no packet tells apart\n{text}\nfrom {mutant:?}"
        );
    }
}

/// Verifies: REQ-FIREWALL-2, REQ-FIREWALL-215. Technique: mutation of the
/// oracle's input, a write of the window taken out, in the input chain
/// and in the early one. Oracle: the comparison itself: a packet whose
/// window a rule writes meets a later test of it as written, which an
/// evaluation that did not write it would not tell apart.
#[test]
fn the_comparison_tells_a_written_window_from_one_left_as_it_came() {
    assert_eq!(RULES[31], "tcp window 0 drop");
    assert_eq!(RULES[39], "tcp window set 1");
    assert_eq!(EARLY[9], "tcp window 0 notrack");
    assert_eq!(EARLY[12], "tcp window 0 notrack tcp window set 1");
    for (original, mutant) in [
        (
            ruleset(&[], &[39, 31], &[], (true, true)),
            ruleset(&[], &[31], &[], (true, true)),
        ),
        (
            ruleset(&[12], &[31], &[], (true, true)),
            ruleset(&[9], &[31], &[], (true, true)),
        ),
    ] {
        assert_eq!(differing(&original, &original, Bound::Unbounded), None);
        assert!(
            differing(&original, &mutant, Bound::Unbounded).is_some(),
            "no packet tells apart\n{original}\nfrom\n{mutant}"
        );
    }
}
