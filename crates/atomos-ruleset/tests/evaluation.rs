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

use atomos_ruleset::evaluation::{Evaluation, Fate, Included, Load, Outcome};
use atomos_ruleset::rules::{
    self, AddressKind, ChainKind, Field, Hook, Interval, Match, Meter, Policy, Ruleset, Statement,
    Term, Values, Verdict, families, protocols, states,
};
use atomos_ruleset::space::{Boundaries, Dimension, NO_INTERFACE, NO_SOCKET, Space};
use proptest::prelude::*;

/// One concrete packet: a value of every field a generated rule reads.
#[derive(Debug, Clone, Copy)]
struct Packet {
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
/// whether the limit or meter of the rule at a line is over -- or, for a
/// set's update without a meter, whether the set is full -- whether what
/// the packet carries is the value the rule at a line compares it with,
/// whether the time its connection has left is as the rule at a line
/// compares it, and whether earlier packets of its connection left a bit of
/// its mark set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Question {
    Listed(usize, u128),
    Over(usize),
    Carried(usize),
    Expiring(usize),
    Marked(u32),
}

impl Packet {
    /// Its value of `field`; `None` where it has no such field.
    fn value(&self, field: Field) -> Option<u128> {
        Some(match field {
            Field::Family => families::IPV4,
            Field::Protocol => self.protocol,
            Field::Ipv4Source => self.source,
            Field::Ipv4Destination => self.target,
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
    all
}

/// The rules a generated chain draws from: every kind of test, statement
/// and verdict the evaluation models, the run-time set `s`, the fixed set
/// `k`, the meters' sets `m` and `n`, the named limit `l`, the set `w` the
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
         \tset w {{\n\t\ttype ipv4_addr\n\t\tsize 65535\n\t\tflags dynamic\n\t}}\n\
         \tlimit l {{\n\t\trate over 5/second\n\t}}\n\
         \tchain fragments {{\n\t\ttype filter hook prerouting priority -450; policy accept;\n\
         \t\tip frag-off & 0x3fff != 0 fib daddr type local drop\n\t}}\n\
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

/// Whether `test` holds of `packet` in `world` -- the kernel's semantics,
/// said again.
fn holds(
    ruleset: &Ruleset,
    line: usize,
    test: &Match,
    packet: &Packet,
    (world, load): (&World, Load),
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
        } => listed(ruleset, set, packet.value(*field), (world, load))? != *negated,
        Match::Flags {
            mask,
            value,
            negated,
        } => {
            packet.protocol == protocols::TCP
                && ((packet.flags & u128::from(*mask) == u128::from(*value)) != *negated)
        }
        Match::Fragment => packet.fragment,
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
        // The packets of the domain carry no content: what they carry is
        // the world's to say, under either load.
        Match::Carried { .. } => asked(world, load, Question::Carried(line))?,
        // What a connection has left is the tracker's to say, under either
        // load; a packet of no connection has none to read.
        Match::Expiration { .. } => {
            tracked(packet.state) && asked(world, load, Question::Expiring(line))?
        }
        Match::ConnectionMark { mask, value } => {
            marked(ruleset, (*mask, *value), packet, (world, load))?
        }
    })
}

/// Whether the set `set` holds `value`, a packet's address, in `world`.
fn listed(
    ruleset: &Ruleset,
    set: &str,
    value: Option<u128>,
    (world, load): (&World, Load),
) -> Result<bool, Unanswered> {
    let value = value.expect("a set of addresses");
    let (place, declared) = ruleset.tables[0]
        .sets
        .iter()
        .enumerate()
        .find(|(_, declared)| declared.name == set)
        .expect("declared");
    // A constant set holds what the ruleset gives it, and nothing changes
    // it; any other is the world's to fill.
    if declared.constant {
        return Ok(declared
            .elements
            .iter()
            .flatten()
            .any(|interval| interval.first <= value && value <= interval.last));
    }
    asked(world, load, Question::Listed(place, value))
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
fn marked(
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
                            if !holds(ruleset, rule.line, test, &packet, world)? {
                                continue 'rules;
                            }
                        }
                        Term::Statement(Statement::Notrack) => packet.state = states::UNTRACKED,
                        Term::Statement(Statement::MarkByInterface(map)) => {
                            if !map.iter().any(|(name, _)| name == packet.input) {
                                continue 'rules;
                            }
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
                Some((Verdict::Drop, number)) => return Ok((1, Some((0, *index, Some(number))))),
                Some((Verdict::Synproxy, number)) => {
                    return Ok((2, Some((0, *index, Some(number)))));
                }
                Some((Verdict::Reset, number)) => {
                    return Ok((3, Some((0, *index, Some(number)))));
                }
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

/// Every fate `packet` meets in some state of the world: the interpreter
/// run in each, the worlds grown by every question a way asks.
fn every_fate(ruleset: &Ruleset, packet: &Packet, load: Load) -> BTreeSet<Concrete> {
    let mut fates = BTreeSet::new();
    let mut worlds = vec![World::new()];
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

/// The atoms `packet` lies in, one of each dimension a rule of the family
/// reads; a class holds it where it holds every one.
fn atoms_of(space: &Space, packet: &Packet) -> Vec<(Dimension, usize)> {
    let at = |dimension: Dimension, value: u128| {
        let atom = space
            .covering(dimension, &[Interval::of(value)])
            .iter()
            .next()
            .expect("every value lies in an atom");
        (dimension, atom)
    };
    vec![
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
        at(Dimension::Family, families::IPV4),
        at(Dimension::Protocol, packet.protocol),
        at(Dimension::Ipv4Source, packet.source),
        at(Dimension::Ipv4Destination, packet.target),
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
    ]
}

/// The fates of the packet in `atoms` among `outcomes`, as the
/// interpreter says them. A class `notrack` made untracked holds the
/// packet whatever state it came with.
fn symbolic(
    space: &Space,
    outcomes: &[Outcome],
    atoms: &[(Dimension, usize)],
) -> BTreeSet<Concrete> {
    let untracked = space
        .covering(Dimension::State, &[Interval::of(states::UNTRACKED)])
        .iter()
        .next()
        .expect("an atom");
    outcomes
        .iter()
        .filter(|outcome| {
            atoms.iter().all(|(dimension, atom)| {
                let held = outcome.class.atoms(*dimension);
                held.contains(*atom) || (*dimension == Dimension::State && held.contains(untracked))
            })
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
        intervals.push((Dimension::Ipv4Source, Interval::of(address(text))));
        intervals.push((Dimension::Ipv4Destination, Interval::of(address(text))));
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

/// The first packet whose fates in the worlds the interpreter runs
/// `interpreted` in differ from those the evaluation of `evaluated` gives
/// the classes that hold it, under either load; `None` where every packet
/// meets the same fates both ways.
fn differing(evaluated: &str, interpreted: &str) -> Option<String> {
    let ruleset = rules::read(evaluated).expect("the family reads");
    let interpreted = rules::read(interpreted).expect("the family reads");
    let evaluation = Evaluation::new(&ruleset, &[] as &[(&str, Included<'_>)], &domain())
        .expect("the family is modelled");
    let space = evaluation.space();
    let packets = packets();
    for load in [Load::Any, Load::Within] {
        let outcomes = evaluation.arriving(&space.everything(), load);
        for packet in &packets {
            let concrete = every_fate(&interpreted, packet, load);
            let found = symbolic(space, &outcomes, &atoms_of(space, packet));
            if found != concrete {
                return Some(format!(
                    "{packet:?} under {load:?}: the evaluation {found:?}, the interpreter {concrete:?}"
                ));
            }
        }
    }
    None
}

/// Every packet's fates in every world, against the evaluation's for the
/// classes that hold it: the same set, under each load.
fn agree(text: &str) -> Result<(), TestCaseError> {
    match differing(text, text) {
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
    assert_eq!(RULES[40], "ip saddr @w drop");
    assert_eq!(RULES[41], "ip saddr != @w accept");
    for input in [[40, 41], [41, 40], [2, 41], [40, 3]] {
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
    assert_eq!(RULES[34], "ct mark set ct mark | 0x1");
    for input in [
        vec![34, 33],
        vec![33, 34, 33],
        vec![35, 34, 35, 33],
        vec![36, 37, 42, 35],
        vec![39, 33, 38],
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
    let original = ruleset(&[], &[36, 37, 39, 33, 38, 40, 5], &[], (false, false));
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
            differing(&original, &mutant).is_some(),
            "no packet tells apart\n{original}\nfrom\n{mutant}"
        );
    }
    assert_eq!(differing(&original, &original), None);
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
            differing(&original, &mutant).is_some(),
            "no packet tells apart\n{original}\nfrom\n{mutant}"
        );
    }
    assert_eq!(differing(&original, &original), None);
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
    let evaluation = Evaluation::new(&ruleset, &[] as &[(&str, Included<'_>)], &domain())
        .expect("the family is modelled");
    let space = evaluation.space();
    for load in [Load::Any, Load::Within] {
        let outcomes = evaluation.sending(&space.everything(), load);
        for packet in &sent_packets() {
            let concrete = every_fate(&interpreted, packet, load);
            let found = symbolic(space, &outcomes, &atoms_of(space, packet));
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
