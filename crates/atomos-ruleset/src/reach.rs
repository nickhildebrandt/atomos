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

/// What a conversation carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

/// What `evaluation` answers each of `questions`, in order. The
/// questions are asked as one class, the smallest cube that holds every
/// one's first packets, and each is answered by its own part of what
/// became of it: the evaluation writes a packet's connection state and
/// mark, never where it arrives, whence or what it carries, so a
/// question's outcomes are the hull's cut to its classes as they were
/// asked ([`asked`]). Whither it writes once: a redirect turns a crossing
/// packet to the machine ([`crate::rules::Verdict::Redirect`]). Such a
/// packet is no answer to a question across, which it never crosses --
/// what is left of that question is unreached --, and it meets a question
/// to the machine on its interface and port as the machine's own does.
///
/// # Errors
///
/// [`Inconsistent`] where the evaluation's own sets do not hold together.
pub(crate) fn answered(
    evaluation: &Evaluation,
    questions: &[Question],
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
