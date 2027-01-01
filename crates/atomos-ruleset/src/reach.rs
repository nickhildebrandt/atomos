// SPDX-License-Identifier: Apache-2.0

//! Who reaches what, asked of the ruleset itself before a version exists
//! (the owner's "who reaches what is checked before the build",
//! 2026-12-24 14:34, D-20261224-1434-19; decision 0309's evaluation): a
//! [`Question`] -- whether a new conversation that arrives on one of some
//! interfaces, from some addresses, reaches the machine or crosses it, with
//! a TCP connection or a UDP datagram to a port, or an echo -- answered by
//! the evaluation of the text the kernel loads, never by a second model of
//! the configuration, with the rule that decides.
//!
//! An [`Answer`] says the whole of the question's class, below every limit
//! (what an ordinary sender meets) and in every state of the sets the
//! machine fills at run time:
//!
//! - [`Verdict::Reached`]: every packet of it is accepted, whatever the sets
//!   hold;
//! - [`Verdict::Depends`]: every packet of it is accepted on some path and
//!   some packet of it is dropped on another -- in a state of the sets (a
//!   narrowing to countries, a threat feed), by a limit it meets, or by a
//!   value it carries -- each said with what it assumed; some of it may be
//!   accepted on every path;
//! - [`Verdict::Partly`]: some packets of it are accepted on some path and
//!   others on none -- an opening narrowed to some sources, say;
//! - [`Verdict::Unreached`]: none of it is accepted, on any path.
//!
//! Beside the verdict, whether some packet is accepted **for certain**,
//! whatever the run-time sets hold, and whether some packet is accepted
//! from a sender **no set lists** -- every set the machine fills empty, as
//! a threat feed that names nobody leaves it: what a claim that nothing
//! reaches is contradicted by, so that a deny-list in front of an opening
//! does not hide it.

use std::collections::BTreeMap;

use crate::evaluation::{
    Assumption, Decision, Evaluation, Fate, Included, Load, Outcome, Unmodelled,
};
use crate::proof::{ECHO_REQUEST, MARTIANS, SYN, ordinary, whole};
use crate::rules::{Interval, Ruleset, families, protocols, states};
use crate::space::{
    Boundaries, Class, DIMENSIONS, Dimension, Inconsistent, NO_INTERFACE, Space, destination,
};

/// Whether a new conversation reaches the machine, or crosses it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// The interfaces it arrives on, any of them.
    pub arriving_on: Vec<String>,
    /// Where it is for.
    pub toward: Toward,
    /// The IPv4 addresses it may come from.
    pub sources: Vec<Interval>,
    /// What it carries.
    pub carrying: Carrying,
}

/// Where a conversation is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Toward {
    /// The machine itself, at its address where the plan fixes it, at any
    /// of its addresses where not.
    Machine {
        /// The machine's IPv4 address the conversation is for.
        address: Option<Interval>,
        /// Whether that address is the machine's on another of its
        /// interfaces than the one the conversation arrives on -- what
        /// `fib daddr . iif` tells apart.
        elsewhere: bool,
    },
    /// A host beyond the machine, out of one of `interfaces`.
    Across {
        /// The interfaces it leaves by, any of them.
        interfaces: Vec<String>,
        /// The IPv4 addresses it is for, where the plan knows them.
        destinations: Option<Vec<Interval>>,
    },
}

/// What a conversation carries: the one classification questions are
/// answered in groups by ([`answers`]), each kind with its port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Carrying {
    /// A TCP connection's first segment, to this port.
    Tcp(u16),
    /// A UDP datagram, to this port.
    Udp(u16),
    /// An ICMP echo request.
    Echo,
    /// Any of them: a TCP connection or a UDP datagram to any port, or an
    /// echo (Q-255's ordinary traffic).
    Ordinary,
}

/// How much of a question's class is accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    /// None of it, in any state.
    Unreached,
    /// Some of it on some path, and the rest on none.
    Partly,
    /// All of it on some path, and some of it dropped on another: in a
    /// state of the sets filled at run time, by a limit or by what it
    /// carries.
    Depends,
    /// All of it, whatever the sets hold.
    Reached,
}

impl Verdict {
    /// The word an answer says it with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Unreached => "unreached",
            Self::Partly => "partly",
            Self::Depends => "depends",
            Self::Reached => "reached",
        }
    }
}

/// One way a packet of a question's class went: a packet of it, where its
/// fate was decided and what its path assumed of the run-time sets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Way {
    /// A packet of it, as a finding says one.
    pub packet: String,
    /// Where its fate was decided.
    pub decided: Decision,
    /// What its path assumed, as a finding says it.
    pub assumed: Vec<String>,
}

/// What the ruleset answers a question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// How much of it is accepted.
    pub verdict: Verdict,
    /// Whether some packet of it is accepted whatever the sets hold.
    pub certain: bool,
    /// Whether some packet of it is accepted from a sender no set filled
    /// at run time lists: with every such set empty, as a threat feed
    /// that names nobody leaves them.
    pub unlisted: bool,
    /// How a packet of it is accepted, where one is: one accepted for
    /// certain where there is one.
    pub accepted: Option<Way>,
    /// How a packet of it is refused, where one is: one never accepted
    /// where there is one.
    pub refused: Option<Way>,
}

/// Every one of `questions` asked of `ruleset`, with each file it includes
/// as `included` says: an answer each, in order.
///
/// # Errors
///
/// [`Unmodelled`] where the ruleset cannot be evaluated, or is not the
/// whole of what the kernel will hold.
pub fn answers(
    ruleset: &Ruleset,
    included: &[(&str, Included<'_>)],
    questions: &[Question],
) -> Result<Vec<Answer>, Unmodelled> {
    whole(ruleset)?;
    let evaluation = Evaluation::new(ruleset, included, &[], &boundaries(questions))?;
    Ok(answered(&evaluation, questions)?)
}

/// What `evaluation` answers each of `questions`, in order. The questions
/// are answered in groups, one for each value of what they carry
/// ([`Carrying`], a kind with its port): a question falls in the group of
/// its own value, so in one and never in none. Each group is asked as one
/// class ([`in_one_class`]). A class is the smallest cube that holds its
/// questions' first packets -- a product of what they arrive on, come from,
/// go to and carry -- so one class of every question would hold each
/// question's sources with every other's port, combinations no question
/// asks; groups apart in what they carry hold none of them, and together
/// no more than the one class did.
///
/// The evaluation writes a packet's connection state and mark, never
/// where it arrives, whence or what it carries; whither it writes once: a
/// redirect turns a crossing packet to the machine
/// ([`crate::rules::Verdict::Redirect`]). Such a packet is no answer to a
/// question across, which it never crosses -- what is left of that
/// question is unreached --, and it meets a question to the machine on its
/// interface and port as the machine's own does.
///
/// # Errors
///
/// [`Inconsistent`] where the evaluation's own sets do not hold together.
pub(crate) fn answered(
    evaluation: &Evaluation,
    questions: &[Question],
) -> Result<Vec<Answer>, Inconsistent> {
    let mut groups: BTreeMap<Carrying, Vec<(usize, &Question)>> = BTreeMap::new();
    for (index, question) in questions.iter().enumerate() {
        groups
            .entry(question.carrying)
            .or_default()
            .push((index, question));
    }
    let mut answered: Vec<(usize, Answer)> = Vec::with_capacity(questions.len());
    for group in groups.into_values() {
        let (indices, asked): (Vec<usize>, Vec<&Question>) = group.into_iter().unzip();
        answered.extend(indices.into_iter().zip(in_one_class(evaluation, &asked)?));
    }
    answered.sort_by_key(|(index, _)| *index);
    Ok(answered.into_iter().map(|(_, answer)| answer).collect())
}

/// What `evaluation` answers each of `questions`, in order, the questions
/// asked as one class, the smallest cube that holds every one's first
/// packets, and each answered by its own part of what became of it: the
/// evaluation writes only a packet's connection state and mark, never where
/// it arrives, whence, whither or what it carries, so a question's outcomes
/// are the class's cut to its classes as they were asked ([`asked`]).
///
/// # Errors
///
/// [`Inconsistent`] where the evaluation's own sets do not hold together.
fn in_one_class(
    evaluation: &Evaluation,
    questions: &[&Question],
) -> Result<Vec<Answer>, Inconsistent> {
    let space = evaluation.space();
    let mut asked_as: Vec<Vec<Class>> = Vec::new();
    let mut hull: Option<Class> = None;
    for question in questions {
        let mut parts = Vec::new();
        for class in classes(space, question)? {
            parts.push(asked(space, &class)?);
            hull = Some(match hull {
                None => class,
                Some(hull) => DIMENSIONS.iter().try_fold(hull, |hull, dimension| {
                    let atoms = hull.atoms(*dimension).or(class.atoms(*dimension))?;
                    hull.set(*dimension, atoms)
                })?,
            });
        }
        asked_as.push(parts);
    }
    let outcomes: Vec<Outcome> = match hull {
        Some(hull) => evaluation.arriving(&hull, Load::Within)?,
        None => Vec::new(),
    };
    let mut answers = Vec::new();
    for parts in &asked_as {
        let mut own: Vec<Outcome> = Vec::new();
        for outcome in &outcomes {
            for part in parts {
                if let Some(class) = outcome.class.and(part)? {
                    own.push(Outcome {
                        class,
                        fate: outcome.fate.clone(),
                        trail: outcome.trail.clone(),
                    });
                }
            }
        }
        answers.push(answer(evaluation, &own)?);
    }
    Ok(answers)
}

/// What the questions cut the space at: their interfaces, addresses,
/// ports and what they carry, and the martians no conversation has.
pub(crate) fn boundaries(questions: &[Question]) -> Boundaries {
    let mut cut = Boundaries::default();
    for dimension in [Dimension::Ipv4Source, Dimension::Ipv4Destination] {
        cut.intervals
            .extend(MARTIANS.iter().map(|martian| (dimension, *martian)));
    }
    for protocol in [protocols::TCP, protocols::UDP, protocols::ICMP] {
        cut.intervals
            .push((Dimension::Protocol, Interval::of(protocol)));
    }
    cut.intervals
        .push((Dimension::IcmpType, Interval::of(ECHO_REQUEST)));
    for question in questions {
        cut.names.extend(question.arriving_on.iter().cloned());
        cut.intervals.extend(
            question
                .sources
                .iter()
                .map(|source| (Dimension::Ipv4Source, *source)),
        );
        match &question.toward {
            Toward::Machine { address, .. } => {
                // The machine's own address, as a destination and as the one
                // source no conversation arriving on a wire has.
                if let Some(address) = address {
                    cut.intervals.extend([
                        (Dimension::Ipv4Destination, *address),
                        (Dimension::Ipv4Source, *address),
                    ]);
                }
            }
            Toward::Across {
                interfaces,
                destinations,
            } => {
                cut.names.extend(interfaces.iter().cloned());
                cut.intervals.extend(
                    destinations
                        .iter()
                        .flatten()
                        .map(|destination| (Dimension::Ipv4Destination, *destination)),
                );
            }
        }
        if let Carrying::Tcp(port) | Carrying::Udp(port) = question.carrying {
            cut.intervals.extend([
                (Dimension::DestinationPort, Interval::of(port.into())),
                (
                    Dimension::OriginalDestinationPort,
                    Interval::of(port.into()),
                ),
            ]);
        }
    }
    cut
}

/// The answer to a question whose first packets met `outcomes`.
fn answer(evaluation: &Evaluation, outcomes: &[Outcome]) -> Result<Answer, Inconsistent> {
    let space = evaluation.space();
    // Each fate's outcomes, those whose path a set filled at run time holds
    // the packet on last: the way an answer says is an ordinary sender's,
    // listed by no set the machine fills, where there is one.
    let (mut accepted, mut refused): (Vec<&Outcome>, Vec<&Outcome>) = outcomes
        .iter()
        .partition(|outcome| outcome.fate == Fate::Accepted);
    accepted.sort_by_key(|outcome| listed(outcome));
    refused.sort_by_key(|outcome| listed(outcome));
    let as_asked = |outcomes: &[&Outcome]| -> Result<Vec<Class>, Inconsistent> {
        outcomes
            .iter()
            .map(|outcome| asked(space, &outcome.class))
            .collect()
    };
    // A packet accepted in a state it meets and refused in none is accepted
    // whatever the sets hold; one refused and accepted in none, never.
    let certain = first_beyond(space, &accepted, &as_asked(&refused)?)?;
    let never = first_beyond(space, &refused, &as_asked(&accepted)?)?;
    let way = |outcome: &Outcome, class: &Class| Way {
        packet: class.packet(space).to_string(),
        decided: evaluation.decision(outcome),
        assumed: evaluation.assumed(&outcome.trail),
    };
    let accepted_way = certain
        .as_ref()
        .map(|(outcome, class)| way(outcome, class))
        .or_else(|| accepted.first().map(|outcome| way(outcome, &outcome.class)));
    let refused_way = never
        .as_ref()
        .map(|(outcome, class)| way(outcome, class))
        .or_else(|| refused.first().map(|outcome| way(outcome, &outcome.class)));
    let verdict = match (accepted.is_empty(), refused.is_empty(), never.is_some()) {
        (true, _, _) => Verdict::Unreached,
        (false, true, _) => Verdict::Reached,
        (false, false, true) => Verdict::Partly,
        (false, false, false) => Verdict::Depends,
    };
    Ok(Answer {
        verdict,
        certain: certain.is_some(),
        unlisted: accepted.first().is_some_and(|outcome| listed(outcome) == 0),
        accepted: accepted_way,
        refused: refused_way,
    })
}

/// The first of `outcomes` with packets, as they were asked, no class of
/// `others` holds, and a class of those packets.
fn first_beyond<'o>(
    space: &Space,
    outcomes: &[&'o Outcome],
    others: &[Class],
) -> Result<Option<(&'o Outcome, Class)>, Inconsistent> {
    for outcome in outcomes {
        for piece in asked(space, &outcome.class)?.without_all(others)? {
            if let Some(beyond) = piece.and(&outcome.class)? {
                return Ok(Some((*outcome, beyond)));
            }
        }
    }
    Ok(None)
}

/// How many sets filled at run time `outcome`'s path took to hold its
/// packet.
fn listed(outcome: &Outcome) -> usize {
    outcome
        .trail
        .assumed
        .iter()
        .filter(|assumption| matches!(assumption, Assumption::Listed { held: true, .. }))
        .count()
}

/// `class` as it was asked: whatever a statement on its way wrote -- the
/// connection's state `notrack` sets, the mark -- taken as anything, so
/// that a packet a path rewrote is the same packet as on a path that did
/// not.
fn asked(space: &Space, class: &Class) -> Result<Class, Inconsistent> {
    [Dimension::State, Dimension::Mark]
        .into_iter()
        .try_fold(class.clone(), |class, dimension| {
            class.set(dimension, space.all(dimension))
        })
}

/// Every packet arriving where `question` arrives, from its sources.
fn arriving(space: &Space, question: &Question) -> Result<Class, Inconsistent> {
    let interfaces = question
        .arriving_on
        .iter()
        .try_fold(space.none(Dimension::InputInterface), |atoms, name| {
            atoms.or(&space.matching(name))
        })?;
    space
        .everything()
        .narrowed(Dimension::InputInterface, &interfaces)?
        .narrowed(
            Dimension::Ipv4Source,
            &space.covering(Dimension::Ipv4Source, &question.sources),
        )
}

/// The packets of `question` before what they carry: arriving where it
/// arrives, from its sources, toward the machine or across it.
fn toward(space: &Space, question: &Question) -> Result<Class, Inconsistent> {
    let point = |dimension, value: u128| space.covering(dimension, &[Interval::of(value)]);
    let base = arriving(space, question)?;
    match &question.toward {
        Toward::Machine { address, elsewhere } => {
            let base = base
                .narrowed(
                    Dimension::OutputInterface,
                    &space.only(Dimension::OutputInterface, NO_INTERFACE),
                )?
                .narrowed(
                    Dimension::Destination,
                    &point(
                        Dimension::Destination,
                        if *elsewhere {
                            destination::ELSEWHERE
                        } else {
                            destination::ARRIVAL
                        },
                    ),
                )?;
            match address {
                Some(address) => base
                    .narrowed(
                        Dimension::Ipv4Destination,
                        &space.covering(Dimension::Ipv4Destination, &[*address]),
                    )?
                    .narrowed(
                        Dimension::Ipv4Source,
                        &space
                            .covering(Dimension::Ipv4Source, &[*address])
                            .complement(),
                    ),
                None => Ok(base),
            }
        }
        Toward::Across {
            interfaces,
            destinations,
        } => {
            let leaving = interfaces
                .iter()
                .try_fold(space.none(Dimension::OutputInterface), |atoms, name| {
                    atoms.or(&space.matching(name))
                })?;
            let base = base
                .narrowed(Dimension::OutputInterface, &leaving)?
                .narrowed(
                    Dimension::Destination,
                    &point(Dimension::Destination, destination::REMOTE),
                )?;
            match destinations {
                Some(destinations) => base.narrowed(
                    Dimension::Ipv4Destination,
                    &space.covering(Dimension::Ipv4Destination, destinations),
                ),
                None => Ok(base),
            }
        }
    }
}

/// The classes of `question`'s first packets: one for each protocol it
/// carries.
fn classes(space: &Space, question: &Question) -> Result<Vec<Class>, Inconsistent> {
    let point = |dimension, value: u128| space.covering(dimension, &[Interval::of(value)]);
    let base = ordinary(space, toward(space, question)?, states::NEW, SYN)?;
    let to_port = |class: Class, protocol: u128, port: u16| -> Result<Class, Inconsistent> {
        class
            .narrowed(Dimension::Protocol, &point(Dimension::Protocol, protocol))?
            .narrowed(
                Dimension::DestinationPort,
                &point(Dimension::DestinationPort, port.into()),
            )?
            .narrowed(
                Dimension::OriginalDestinationPort,
                &point(Dimension::OriginalDestinationPort, port.into()),
            )
    };
    let echo = |class: Class| -> Result<Class, Inconsistent> {
        class
            .narrowed(
                Dimension::Protocol,
                &point(Dimension::Protocol, protocols::ICMP),
            )?
            .narrowed(Dimension::Family, &point(Dimension::Family, families::IPV4))?
            .narrowed(
                Dimension::IcmpType,
                &point(Dimension::IcmpType, ECHO_REQUEST),
            )
    };
    let carried = match question.carrying {
        Carrying::Tcp(port) => vec![to_port(base, protocols::TCP, port)?],
        Carrying::Udp(port) => vec![to_port(base, protocols::UDP, port)?],
        Carrying::Echo => vec![echo(base)?],
        Carrying::Ordinary => vec![
            base.clone().narrowed(
                Dimension::Protocol,
                &point(Dimension::Protocol, protocols::TCP),
            )?,
            base.clone().narrowed(
                Dimension::Protocol,
                &point(Dimension::Protocol, protocols::UDP),
            )?,
            echo(base)?,
        ],
    };
    Ok(carried
        .into_iter()
        .filter(|class| !class.is_empty())
        .collect())
}

#[cfg(test)]
mod tests {
    //! The answers grouped by what each question carries, held to the
    //! answers of one class of every question -- the oracle, the form the
    //! answers were given in before they were grouped, which lives here
    //! alone: the class is a product, so it holds combinations no question
    //! asks, and the groups are to answer every question as it did.

    use proptest::prelude::*;

    use super::{Answer, Carrying, Question, Toward, Verdict, answered, boundaries, in_one_class};
    use crate::evaluation::{Evaluation, Included};
    use crate::rules::{self, Interval};

    /// A machine's ruleset: what its own loopback sends, the connections it
    /// keeps, and each of `input`'s rules, before its policy drops the rest;
    /// a forward chain of `forward`'s rules, its policy drop.
    fn ruleset(input: &[&str], forward: &[&str]) -> String {
        let rules = |rules: &[&str]| -> String {
            rules
                .iter()
                .flat_map(|rule| ["\t\t", *rule, "\n"])
                .collect()
        };
        format!(
            "flush ruleset\ntable inet atomos {{\n\
             \tset blocked {{ type ipv4_addr; flags interval; }}\n\
             \tchain input {{\n\
             \t\ttype filter hook input priority filter; policy drop;\n\
             \t\tiif \"lo\" accept\n\
             \t\tct state established,related accept\n\
             \t\tct state invalid drop\n\
             {}\
             \t}}\n\
             \tchain forward {{\n\
             \t\ttype filter hook forward priority filter; policy drop;\n\
             \t\tct state established,related accept\n\
             {}\
             \t}}\n\
             }}\n",
            rules(input),
            rules(forward)
        )
    }

    /// The resolver's ports of the private network -- its datagrams on 53,
    /// TCP over TLS on 853 -- and SSH there.
    const RESOLVER: [&str; 3] = [
        "iifname \"private\" udp dport 53 accept",
        "iifname \"private\" tcp dport 853 accept",
        "iifname \"private\" tcp dport 22 accept",
    ];

    /// A question from `private`'s subnet arriving on `from`.
    fn question(from: &str, toward: Toward, carrying: Carrying) -> Question {
        Question {
            arriving_on: vec![from.to_owned()],
            toward,
            sources: vec![Interval {
                first: 0xc0a8_0a00,
                last: 0xc0a8_0aff,
            }],
            carrying,
        }
    }

    /// The machine at 192.168.10.1.
    fn machine() -> Toward {
        Toward::Machine {
            address: Some(Interval::of(0xc0a8_0a01)),
            elsewhere: false,
        }
    }

    /// `text`'s evaluation, cut at `questions`.
    fn evaluated(text: &str, questions: &[Question]) -> Evaluation {
        let read = rules::read(text)
            .unwrap_or_else(|error| panic!("{}\n{text}", atomos_error::said(&error)));
        Evaluation::new(
            &read,
            &[] as &[(&str, Included<'_>)],
            &[],
            &boundaries(questions),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// What an answer says of its question: how much of it is accepted,
    /// whether some packet for certain and from a sender no set lists. The
    /// way it says one packet by is one of several, as the classes are cut.
    type Said = (Verdict, bool, bool);

    /// What `answer` says ([`Said`]).
    fn said(answer: &Answer) -> Said {
        (answer.verdict, answer.certain, answer.unlisted)
    }

    /// `questions` answered in groups and as one class: what each says.
    fn both(text: &str, questions: &[Question]) -> (Vec<Said>, Vec<Said>) {
        let evaluation = evaluated(text, questions);
        let grouped = answered(&evaluation, questions)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let asked: Vec<&Question> = questions.iter().collect();
        let one_class = in_one_class(&evaluation, &asked)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        (
            grouped.iter().map(said).collect(),
            one_class.iter().map(said).collect(),
        )
    }

    /// Verifies: REQ-FIREWALL-218. Technique: equivalence classes, the
    /// resolver's ports asked beside each other -- UDP 53 and TCP 853 open,
    /// TCP 53, TCP 123 and UDP 853, which one class of them all would hold,
    /// asked of their own -- and a planted hole, 853 opened to the uplink.
    /// Oracle: the answers of one class of every question (the form before
    /// the groups, in this test alone), and the specification (first match:
    /// what a rule accepts is reached, the policy drops the rest).
    #[test]
    fn the_groups_answer_the_resolver_s_ports_as_one_class_does_and_find_a_hole() {
        let asked = [
            question("private", machine(), Carrying::Udp(53)),
            question("private", machine(), Carrying::Tcp(853)),
            question("private", machine(), Carrying::Tcp(22)),
            question("private", machine(), Carrying::Tcp(53)),
            question("private", machine(), Carrying::Tcp(123)),
            question("private", machine(), Carrying::Udp(853)),
            question("uplink", machine(), Carrying::Tcp(853)),
        ];
        let reached = |found: &[Said]| -> Vec<Verdict> {
            found.iter().map(|(verdict, _, _)| *verdict).collect()
        };
        let (grouped, one_class) = both(&ruleset(&RESOLVER, &[]), &asked);
        assert_eq!(grouped, one_class);
        assert_eq!(
            reached(&grouped),
            [
                Verdict::Reached,
                Verdict::Reached,
                Verdict::Reached,
                Verdict::Unreached,
                Verdict::Unreached,
                Verdict::Unreached,
                Verdict::Unreached,
            ]
        );
        // The hole: 853 open to the uplink as well, which both find.
        let holed: Vec<&str> = RESOLVER
            .into_iter()
            .chain(["iifname \"uplink\" tcp dport 853 accept"])
            .collect();
        let (grouped, one_class) = both(&ruleset(&holed, &[]), &asked);
        assert_eq!(grouped, one_class);
        assert_eq!(reached(&grouped).last(), Some(&Verdict::Reached));
    }

    /// What a drawn question carries: the resolver's and SSH's ports over
    /// each protocol, an echo, or any of them.
    fn carried() -> impl Strategy<Value = Carrying> {
        prop_oneof![
            prop::sample::select(vec![22_u16, 53, 123, 853]).prop_map(Carrying::Tcp),
            prop::sample::select(vec![53_u16, 123, 853]).prop_map(Carrying::Udp),
            Just(Carrying::Echo),
            Just(Carrying::Ordinary),
        ]
    }

    /// A drawn question: from the private network or the uplink, to the
    /// machine or across it to the other.
    fn drawn() -> impl Strategy<Value = Question> {
        (any::<bool>(), any::<bool>(), carried()).prop_map(|(private, across, carrying)| {
            let (from, to) = if private {
                ("private", "uplink")
            } else {
                ("uplink", "private")
            };
            let toward = if across {
                Toward::Across {
                    interfaces: vec![to.to_owned()],
                    destinations: None,
                }
            } else {
                machine()
            };
            question(from, toward, carrying)
        })
    }

    /// The rules a drawn ruleset takes its input chain's from.
    const INPUT: [&str; 6] = [
        "iifname \"private\" udp dport 53 accept",
        "iifname \"private\" tcp dport 853 accept",
        "iifname \"uplink\" tcp dport 853 accept",
        "iifname \"private\" tcp dport 22 accept",
        "ip saddr @blocked drop",
        "iifname \"private\" icmp type echo-request accept",
    ];

    /// The rules a drawn ruleset takes its forward chain's from.
    const FORWARD: [&str; 3] = [
        "iifname \"private\" oifname \"uplink\" accept",
        "iifname \"uplink\" oifname \"private\" tcp dport 853 accept",
        "iifname \"private\" oifname \"uplink\" udp dport 123 drop",
    ];

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-FIREWALL-218. Technique: property, drawn rulesets
        /// -- each of a machine's rules there or not -- and drawn
        /// questions of every kind, several at once. Oracle: the answers
        /// of one class of every question (the form before the groups, in
        /// this test alone): the groups answer each as it does.
        #[test]
        fn grouped_answers_are_the_answers_of_one_class(
            input in prop::sample::subsequence(INPUT.to_vec(), 0..=INPUT.len()),
            forward in prop::sample::subsequence(FORWARD.to_vec(), 0..=FORWARD.len()),
            asked in prop::collection::vec(drawn(), 1..6),
        ) {
            let (grouped, one_class) = both(&ruleset(&input, &forward), &asked);
            prop_assert_eq!(grouped, one_class);
        }
    }
}
