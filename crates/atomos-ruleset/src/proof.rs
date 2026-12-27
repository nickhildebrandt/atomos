// SPDX-License-Identifier: Apache-2.0

//! The properties a version's ruleset is proved to hold against the plan's
//! intent before the version exists (roadmap M21.24; the owner's A-8 (a),
//! 2026-12-18):
//!
//! - **V1, the isolation matrix.** For every ordered pair of interfaces --
//!   each network's, the loopback's aside, and every interface the plan
//!   does not name -- a new conversation crossing the machine is accepted
//!   in some run-time state exactly where a crossing of the intent permits
//!   it: never where none does, whatever the run-time sets hold and however
//!   loaded the limits are; and, below every limit, in some state of the
//!   sets wherever one does.
//! - **V2, the administrators' way in.** Every packet of an administrator's
//!   way in -- its new connection and what follows on it, from every
//!   address the plan lets an administrator come from -- is accepted below
//!   every limit, and every answer its service's socket sends on it leaves,
//!   **whatever every set filled at run time holds**: no threat feed, list
//!   of countries or other set the machine fills itself can cut the
//!   administrators off, on the way in or on the way back.
//!
//! Both are proved of IPv4 alone (decision 0309): the classes asked of are
//! IPv4 packets, and what the ruleset does with IPv6 is not proved here.
//! The ruleset must be the whole of what the kernel holds, beginning with
//! `flush ruleset`.
//!
//! Each property is refuted with one packet of the first class that breaks
//! it, the rule that decided its fate and what its path assumed: one
//! finding for each crossing and each way in, its root cause (Q-338).

use std::fmt;

use crate::evaluation::{Assumption, Evaluation, Fate, Included, Load, Outcome, Place, Unmodelled};
use crate::rules::{Interval, Ruleset, families, protocols, states};
use crate::space::{
    Atoms, Boundaries, Class, Dimension, Interface, NO_INTERFACE, NO_SOCKET, Space, destination,
    reverse_path,
};

/// Addresses no packet that arrives at a machine or crosses it has as
/// its source or destination: "this network" (`0.0.0.0/8`), the loopback
/// (`127.0.0.0/8`), multicast and the reserved block above it
/// (`224.0.0.0/3`) -- RFC 1122 section 3.2.1.3, RFC 1812 section 5.3.7.
/// The properties hold for every other address.
pub const MARTIANS: [Interval; 3] = [
    Interval {
        first: 0,
        last: 0x00ff_ffff,
    },
    Interval {
        first: 0x7f00_0000,
        last: 0x7fff_ffff,
    },
    Interval {
        first: 0xe000_0000,
        last: 0xffff_ffff,
    },
];

/// What the plan intends the ruleset to do.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Intent {
    /// The interfaces the plan names, each a network's.
    pub interfaces: Vec<String>,
    /// What may cross between them.
    pub crossings: Vec<Crossing>,
    /// The administrators' ways in.
    pub ways_in: Vec<WayIn>,
}

/// One crossing the plan permits: from an interface to an interface,
/// what it carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Crossing {
    /// The interface it comes in on.
    pub from: String,
    /// The interface it leaves by.
    pub to: String,
    /// What it carries.
    pub carried: Carried,
    /// The IPv4 sources it is from, where it is from some alone.
    pub sources: Option<Vec<Interval>>,
    /// The IPv4 destinations it is to, where it is to some alone.
    pub destinations: Option<Vec<Interval>>,
    /// Why it is permitted, as a refutation says it: `firewall.routes,
    /// private to uplink`.
    pub because: String,
}

/// What a crossing carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Carried {
    /// Everything, every protocol.
    Everything,
    /// Every TCP and UDP port, and an ICMP echo request (Q-255).
    Ordinary,
    /// These TCP and UDP ports alone.
    Ports {
        /// The TCP ports.
        tcp: Vec<u16>,
        /// The UDP ports.
        udp: Vec<u16>,
    },
}

/// One of the administrators' ways in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WayIn {
    /// The interface it arrives on.
    pub interface: String,
    /// Its transport protocol, [`protocols::TCP`] or [`protocols::UDP`].
    pub protocol: u128,
    /// Its port.
    pub port: u16,
    /// The IPv4 addresses an administrator may come from.
    pub sources: Vec<Interval>,
    /// The machine's IPv4 address there, where the plan fixes it.
    pub destination: Option<Interval>,
    /// The account whose socket answers it -- `sshd`'s, root's -- or `None`
    /// for one of the kernel's own, which no process opened: `WireGuard`'s.
    pub answered_by: Option<String>,
    /// What it is, as a refutation says it: `ssh on private`.
    pub because: String,
}

/// A property.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Property {
    /// V1, the isolation matrix.
    Isolation,
    /// V2, the administrators' way in.
    WayIn,
}

impl fmt::Display for Property {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Isolation => "V1, the isolation matrix",
            Self::WayIn => "V2, the administrators' way in",
        })
    }
}

/// One way the ruleset breaks a property.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// The property.
    pub property: Property,
    /// What breaks it, in a sentence: `a new conversation from guests to
    /// private, which no crossing permits, is accepted`.
    pub what: String,
    /// A packet of the class that breaks it.
    pub packet: String,
    /// Where its fate was decided: the rule's line and text, or the
    /// policy of its chain.
    pub decided: String,
    /// What its path assumed of the run-time sets and the limits.
    pub assumed: Vec<String>,
}

impl fmt::Display for Finding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let when = if self.assumed.is_empty() {
            String::new()
        } else {
            format!(", when {}", self.assumed.join(" and "))
        };
        write!(
            formatter,
            "{}: {} -- {}, {}{when}",
            self.property, self.what, self.packet, self.decided
        )
    }
}

/// What a proof found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proven {
    /// The classes of packets evaluated, every property's together.
    pub classes: usize,
    /// The crossings V1 held for, and the pairs it held closed.
    pub pairs: usize,
    /// The ways in V2 held for.
    pub ways_in: usize,
}

/// Why a ruleset was not proved.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// It cannot be evaluated.
    #[error("the ruleset cannot be evaluated")]
    Unmodelled(#[source] Unmodelled),
    /// It breaks a property.
    #[error("{}", said(.0))]
    Refuted(Vec<Finding>),
}

/// `findings`, one to a line.
fn said(findings: &[Finding]) -> String {
    let lines: Vec<String> = findings.iter().map(ToString::to_string).collect();
    format!(
        "the ruleset breaks {} of the plan's properties:\n{}",
        findings.len(),
        lines.join("\n")
    )
}

/// Prove `ruleset`, with what it includes as `included` says, against
/// `intent`.
///
/// # Errors
///
/// [`Error::Unmodelled`] where the ruleset cannot be evaluated;
/// [`Error::Refuted`] with every finding where it breaks a property.
pub fn prove(
    ruleset: &Ruleset,
    included: &[(&str, Included<'_>)],
    intent: &Intent,
) -> Result<Proven, Error> {
    if !ruleset.flushes {
        return Err(Error::Unmodelled(Unmodelled::Construct {
            line: 1,
            what: "a ruleset that does not begin with `flush ruleset`, which the kernel merges \
                   with the one it holds"
                .to_owned(),
        }));
    }
    let evaluation =
        Evaluation::new(ruleset, included, &boundaries(intent)).map_err(Error::Unmodelled)?;
    let prover = Prover {
        evaluation: &evaluation,
        space: evaluation.space(),
        intent,
    };
    let mut findings = Vec::new();
    let mut classes = 0;
    let (pairs, isolated) = prover.isolation(&mut classes);
    findings.extend(isolated);
    for way in &intent.ways_in {
        findings.extend(prover.way_in(way, &mut classes));
    }
    if findings.is_empty() {
        Ok(Proven {
            classes,
            pairs,
            ways_in: intent.ways_in.len(),
        })
    } else {
        Err(Error::Refuted(findings))
    }
}

/// What the intent cuts the space at.
fn boundaries(intent: &Intent) -> Boundaries {
    let mut cut = Boundaries {
        names: intent.interfaces.clone(),
        intervals: Vec::new(),
        accounts: Vec::new(),
    };
    for dimension in [Dimension::Ipv4Source, Dimension::Ipv4Destination] {
        cut.intervals
            .extend(MARTIANS.iter().map(|martian| (dimension, *martian)));
    }
    for crossing in &intent.crossings {
        cut.names
            .extend([crossing.from.clone(), crossing.to.clone()]);
        let addresses = [
            (Dimension::Ipv4Source, &crossing.sources),
            (Dimension::Ipv4Destination, &crossing.destinations),
        ];
        for (dimension, intervals) in addresses {
            for interval in intervals.iter().flatten() {
                cut.intervals.push((dimension, *interval));
            }
        }
        if let Carried::Ports { tcp, udp } = &crossing.carried {
            for port in tcp.iter().chain(udp) {
                cut.intervals
                    .push((Dimension::DestinationPort, Interval::of((*port).into())));
            }
        }
    }
    for way in &intent.ways_in {
        cut.names.push(way.interface.clone());
        cut.accounts.extend(way.answered_by.iter().cloned());
        cut.intervals.extend([
            (Dimension::Protocol, Interval::of(way.protocol)),
            (Dimension::DestinationPort, Interval::of(way.port.into())),
            (Dimension::SourcePort, Interval::of(way.port.into())),
            (
                Dimension::OriginalDestinationPort,
                Interval::of(way.port.into()),
            ),
        ]);
        cut.intervals.extend(
            way.sources
                .iter()
                .map(|source| (Dimension::Ipv4Source, *source)),
        );
        // The machine's address there, as a destination and as the one
        // source no administrator has.
        if let Some(address) = &way.destination {
            cut.intervals.extend([
                (Dimension::Ipv4Destination, *address),
                (Dimension::Ipv4Source, *address),
            ]);
        }
    }
    for protocol in [protocols::TCP, protocols::UDP, protocols::ICMP] {
        cut.intervals
            .push((Dimension::Protocol, Interval::of(protocol)));
    }
    cut.intervals
        .push((Dimension::IcmpType, Interval::of(ECHO_REQUEST)));
    cut
}

/// ICMP's echo request.
const ECHO_REQUEST: u128 = 8;

/// The TCP flags of a connection's first packet, `syn`.
const SYN: u128 = 2;

/// The TCP flags of a packet on an established connection, `ack`.
const ACK: u128 = 16;

/// The TCP flags of the answer to a connection's first packet, `syn|ack`.
const SYN_ACK: u128 = SYN | ACK;

/// The evaluation, and what it is held to.
struct Prover<'p> {
    evaluation: &'p Evaluation,
    space: &'p Space,
    intent: &'p Intent,
}

impl Prover<'_> {
    /// The atoms of `dimension` `intervals` cover.
    fn covering(&self, dimension: Dimension, intervals: &[Interval]) -> Atoms {
        self.space.covering(dimension, intervals)
    }

    /// The atoms of the interface `name`.
    fn interface(&self, dimension: Dimension, name: &str) -> Atoms {
        debug_assert!(dimension.is_named(), "{dimension:?}");
        self.space.matching(name)
    }

    /// Every interface a packet may arrive on or leave by but the
    /// loopback: each the plan names, and every one it does not.
    fn interfaces(&self, dimension: Dimension) -> Atoms {
        debug_assert!(dimension.is_named(), "{dimension:?}");
        self.space.any_interface_but_the_loopback()
    }

    /// The addresses of `dimension` that are no martian.
    fn plausible(&self, dimension: Dimension) -> Atoms {
        self.covering(dimension, &MARTIANS).complement()
    }

    /// The class of what is new from `class`'s point of view on: IPv4, its
    /// connection's first packet in the original direction, a route back
    /// to its source through the interface it came in on, no fragment, no
    /// source of the machine's own.
    fn ordinary(&self, class: Class, state: u128, flags: u128) -> Class {
        let point = |dimension, value| self.covering(dimension, &[Interval::of(value)]);
        class
            .narrowed(Dimension::Family, &point(Dimension::Family, families::IPV4))
            .narrowed(Dimension::State, &point(Dimension::State, state))
            .narrowed(Dimension::Flags, &point(Dimension::Flags, flags))
            .narrowed(Dimension::Direction, &point(Dimension::Direction, 0))
            .narrowed(
                Dimension::ReversePath,
                &point(Dimension::ReversePath, reverse_path::STRICT),
            )
            .narrowed(Dimension::Source, &point(Dimension::Source, 1))
            .narrowed(Dimension::Fragment, &point(Dimension::Fragment, 0))
            .narrowed(
                Dimension::Ipv4Source,
                &self.plausible(Dimension::Ipv4Source),
            )
            .narrowed(
                Dimension::Ipv4Destination,
                &self.plausible(Dimension::Ipv4Destination),
            )
    }

    /// The classes a crossing permits, of any state.
    fn permitted(&self, crossing: &Crossing) -> Vec<Class> {
        let base = self
            .space
            .everything()
            .narrowed(
                Dimension::InputInterface,
                &self.interface(Dimension::InputInterface, &crossing.from),
            )
            .narrowed(
                Dimension::OutputInterface,
                &self.interface(Dimension::OutputInterface, &crossing.to),
            );
        let base = match &crossing.sources {
            Some(sources) => base
                .narrowed(
                    Dimension::Family,
                    &self.covering(Dimension::Family, &[Interval::of(families::IPV4)]),
                )
                .narrowed(
                    Dimension::Ipv4Source,
                    &self.covering(Dimension::Ipv4Source, sources),
                ),
            None => base,
        };
        let base = match &crossing.destinations {
            Some(destinations) => base
                .narrowed(
                    Dimension::Family,
                    &self.covering(Dimension::Family, &[Interval::of(families::IPV4)]),
                )
                .narrowed(
                    Dimension::Ipv4Destination,
                    &self.covering(Dimension::Ipv4Destination, destinations),
                ),
            None => base,
        };
        let protocol =
            |protocol: u128| self.covering(Dimension::Protocol, &[Interval::of(protocol)]);
        let ports = |ports: &[u16]| {
            let intervals: Vec<Interval> = ports
                .iter()
                .map(|port| Interval::of((*port).into()))
                .collect();
            self.covering(Dimension::DestinationPort, &intervals)
        };
        match &crossing.carried {
            Carried::Everything => vec![base],
            Carried::Ordinary => vec![
                base.clone()
                    .narrowed(Dimension::Protocol, &protocol(protocols::TCP)),
                base.clone()
                    .narrowed(Dimension::Protocol, &protocol(protocols::UDP)),
                base.narrowed(Dimension::Protocol, &protocol(protocols::ICMP))
                    .narrowed(
                        Dimension::Family,
                        &self.covering(Dimension::Family, &[Interval::of(families::IPV4)]),
                    )
                    .narrowed(
                        Dimension::IcmpType,
                        &self.covering(Dimension::IcmpType, &[Interval::of(ECHO_REQUEST)]),
                    ),
            ],
            Carried::Ports { tcp, udp } => [(protocols::TCP, tcp), (protocols::UDP, udp)]
                .into_iter()
                .filter(|(_, ports)| !ports.is_empty())
                .map(|(number, listed)| {
                    base.clone()
                        .narrowed(Dimension::Protocol, &protocol(number))
                        .narrowed(Dimension::DestinationPort, &ports(listed))
                })
                .collect(),
        }
        .into_iter()
        .filter(|class| !class.is_empty())
        .collect()
    }

    /// V1: what is accepted across never exceeds what the crossings
    /// permit, and what they permit is accepted below the limits in some
    /// state of the sets. How many pairs it held for, and its findings.
    fn isolation(&self, classes: &mut usize) -> (usize, Vec<Finding>) {
        let mut findings = Vec::new();
        let remote = self.covering(Dimension::Destination, &[Interval::of(destination::REMOTE)]);
        let starting = self.covering(
            Dimension::State,
            &[Interval::of(states::NEW), Interval::of(states::INVALID)],
        );
        let across = self
            .space
            .everything()
            .narrowed(
                Dimension::InputInterface,
                &self.interfaces(Dimension::InputInterface),
            )
            .narrowed(
                Dimension::OutputInterface,
                &self.interfaces(Dimension::OutputInterface),
            )
            .narrowed(Dimension::Destination, &remote)
            .narrowed(
                Dimension::Family,
                &self.covering(Dimension::Family, &[Interval::of(families::IPV4)]),
            )
            .narrowed(Dimension::State, &starting);
        let permitted: Vec<Class> = self
            .intent
            .crossings
            .iter()
            .flat_map(|crossing| self.permitted(crossing))
            .collect();
        let outcomes = self.evaluation.arriving(&across, Load::Any);
        *classes += outcomes.len();
        // One finding for each place that accepts what no crossing permits,
        // its root cause, with every pair of interfaces it opens.
        let mut opened: Vec<(Vec<(Interface, Interface)>, Finding)> = Vec::new();
        for outcome in outcomes
            .iter()
            .filter(|outcome| outcome.fate == Fate::Accepted)
        {
            let decided = self.fate(outcome);
            for piece in outcome.class.without_all(&permitted) {
                let pairs = self.pairs(&piece);
                if let Some((known, _)) = opened
                    .iter_mut()
                    .find(|(_, finding)| finding.decided == decided)
                {
                    for pair in pairs {
                        if !known.contains(&pair) {
                            known.push(pair);
                        }
                    }
                    continue;
                }
                opened.push((
                    pairs,
                    Finding {
                        property: Property::Isolation,
                        what: String::new(),
                        packet: piece.packet(self.space).to_string(),
                        decided: decided.clone(),
                        assumed: assumed(outcome),
                    },
                ));
            }
        }
        for (pairs, mut finding) in opened {
            let said: Vec<String> = pairs
                .iter()
                .map(|(from, to)| format!("from {from} to {to}"))
                .collect();
            finding.what = if let [one] = &said[..] {
                format!(
                    "a new conversation {one}, which no crossing of the plan permits, is accepted"
                )
            } else {
                format!(
                    "new conversations {}, which no crossing of the plan permits, are accepted",
                    said.join(", ")
                )
            };
            findings.push(finding);
        }
        for crossing in &self.intent.crossings {
            if let Some(finding) = self.closed(crossing, classes) {
                findings.push(finding);
            }
        }
        (self.intent.crossings.len(), findings)
    }

    /// A crossing the ruleset never accepts all of below the limits,
    /// whatever the sets hold: its finding.
    fn closed(&self, crossing: &Crossing, classes: &mut usize) -> Option<Finding> {
        let remote = self.covering(Dimension::Destination, &[Interval::of(destination::REMOTE)]);
        for permitted in self.permitted(crossing) {
            let first = self
                .ordinary(permitted, states::NEW, SYN)
                .narrowed(Dimension::Destination, &remote);
            if first.is_empty() {
                continue;
            }
            let outcomes = self.evaluation.arriving(&first, Load::Within);
            *classes += outcomes.len();
            let accepted: Vec<Class> = outcomes
                .iter()
                .filter(|outcome| outcome.fate == Fate::Accepted)
                .map(|outcome| outcome.class.clone())
                .collect();
            // Every packet of `first` meets a fate, so what no state accepts
            // lies in an outcome that is refused.
            let refused = outcomes
                .iter()
                .filter(|outcome| outcome.fate != Fate::Accepted)
                .find_map(|outcome| {
                    let missing = outcome.class.without_all(&accepted).into_iter().next()?;
                    Some((outcome, missing))
                });
            if let Some((refused, missing)) = refused {
                return Some(Finding {
                    property: Property::Isolation,
                    what: format!(
                        "a new conversation {} permits is never accepted",
                        crossing.because
                    ),
                    packet: missing.packet(self.space).to_string(),
                    decided: self.fate(refused),
                    assumed: assumed(refused),
                });
            }
        }
        None
    }

    /// V2 for one way in: its findings.
    fn way_in(&self, way: &WayIn, classes: &mut usize) -> Vec<Finding> {
        let point = |dimension, value| self.covering(dimension, &[Interval::of(value)]);
        let to_the_machine = self
            .space
            .everything()
            .narrowed(
                Dimension::InputInterface,
                &self.interface(Dimension::InputInterface, &way.interface),
            )
            .narrowed(
                Dimension::OutputInterface,
                &Atoms::only(self.space.size(Dimension::OutputInterface), NO_INTERFACE),
            )
            .narrowed(
                Dimension::Destination,
                &point(Dimension::Destination, destination::ARRIVAL),
            )
            .narrowed(
                Dimension::Protocol,
                &point(Dimension::Protocol, way.protocol),
            )
            .narrowed(
                Dimension::DestinationPort,
                &point(Dimension::DestinationPort, way.port.into()),
            )
            .narrowed(
                Dimension::OriginalDestinationPort,
                &point(Dimension::OriginalDestinationPort, way.port.into()),
            )
            .narrowed(
                Dimension::Ipv4Source,
                &self.covering(Dimension::Ipv4Source, &way.sources),
            );
        // The machine's own address is no administrator's: a packet from it
        // arriving on a wire is forged.
        let to_the_machine = match &way.destination {
            Some(address) => to_the_machine
                .narrowed(
                    Dimension::Ipv4Destination,
                    &self.covering(Dimension::Ipv4Destination, &[*address]),
                )
                .narrowed(
                    Dimension::Ipv4Source,
                    &self
                        .covering(Dimension::Ipv4Source, &[*address])
                        .complement(),
                ),
            None => to_the_machine,
        };
        let mut findings = Vec::new();
        for (state, flags, what) in [
            (states::NEW, SYN, "its first packet"),
            (states::ESTABLISHED, ACK, "a packet of its connection"),
        ] {
            let class = self.ordinary(to_the_machine.clone(), state, flags);
            if class.is_empty() {
                // Nothing to prove is no proof: the plan lets no
                // administrator come in this way.
                findings.push(Finding {
                    property: Property::WayIn,
                    what: format!(
                        "{} has no address an administrator may come from but martians and the \
                         machine's own",
                        way.because
                    ),
                    packet: format!("none of {}", way.because),
                    decided: "by the plan's addresses".to_owned(),
                    assumed: Vec::new(),
                });
                break;
            }
            let outcomes = self.evaluation.arriving(&class, Load::Within);
            *classes += outcomes.len();
            if let Some(refused) = outcomes
                .iter()
                .find(|outcome| outcome.fate != Fate::Accepted)
            {
                findings.push(Finding {
                    property: Property::WayIn,
                    what: format!("{what} of {} is not accepted", way.because),
                    packet: refused.class.packet(self.space).to_string(),
                    decided: self.fate(refused),
                    assumed: assumed(refused),
                });
                break;
            }
        }
        if findings.is_empty() {
            findings.extend(self.answered(way, classes));
        }
        findings
    }

    /// V2's way back for one way in: every answer its service sends on it
    /// -- the answer to its first packet and what follows, from its port, by
    /// the socket of the account that answers it, to every address an
    /// administrator may come from, out by the interface it came in on --
    /// leaves below the limits, whatever the sets hold. What the kernel
    /// answers by itself, a reset or a SYN cookie's answer, is beyond it, as
    /// what the limits refuse is. Its finding, where one does not.
    fn answered(&self, way: &WayIn, classes: &mut usize) -> Option<Finding> {
        let point = |dimension, value| self.covering(dimension, &[Interval::of(value)]);
        let socket = way
            .answered_by
            .as_ref()
            .map_or(NO_SOCKET, |account| self.space.account(account));
        let back = self
            .space
            .everything()
            .narrowed(
                Dimension::OutputInterface,
                &self.interface(Dimension::OutputInterface, &way.interface),
            )
            .narrowed(Dimension::Family, &point(Dimension::Family, families::IPV4))
            .narrowed(
                Dimension::Protocol,
                &point(Dimension::Protocol, way.protocol),
            )
            .narrowed(
                Dimension::SourcePort,
                &point(Dimension::SourcePort, way.port.into()),
            )
            .narrowed(
                Dimension::OriginalDestinationPort,
                &point(Dimension::OriginalDestinationPort, way.port.into()),
            )
            .narrowed(
                Dimension::Ipv4Destination,
                &self
                    .covering(Dimension::Ipv4Destination, &way.sources)
                    .and(&self.plausible(Dimension::Ipv4Destination)),
            )
            .narrowed(
                Dimension::State,
                &point(Dimension::State, states::ESTABLISHED),
            )
            .narrowed(Dimension::Direction, &point(Dimension::Direction, 1))
            .narrowed(
                Dimension::Destination,
                &point(Dimension::Destination, destination::REMOTE),
            )
            .narrowed(Dimension::Source, &point(Dimension::Source, 0))
            .narrowed(Dimension::Fragment, &point(Dimension::Fragment, 0))
            .narrowed(
                Dimension::SocketUser,
                &Atoms::only(self.space.size(Dimension::SocketUser), socket),
            );
        // From the machine's own address there, where the plan fixes it.
        let back = match &way.destination {
            Some(address) => back
                .narrowed(
                    Dimension::Ipv4Source,
                    &self.covering(Dimension::Ipv4Source, &[*address]),
                )
                .narrowed(
                    Dimension::Ipv4Destination,
                    &self
                        .covering(Dimension::Ipv4Destination, &[*address])
                        .complement(),
                ),
            None => back,
        };
        let flags: &[(u128, &str)] = if way.protocol == protocols::TCP {
            &[
                (SYN_ACK, "the answer to its first packet"),
                (ACK, "an answer on its connection"),
            ]
        } else {
            &[(0, "an answer on its connection")]
        };
        for (flags, what) in flags {
            let class = back
                .clone()
                .narrowed(Dimension::Flags, &point(Dimension::Flags, *flags));
            let outcomes = self.evaluation.sending(&class, Load::Within);
            *classes += outcomes.len();
            if let Some(refused) = outcomes
                .iter()
                .find(|outcome| outcome.fate != Fate::Accepted)
            {
                return Some(Finding {
                    property: Property::WayIn,
                    what: format!("{what} of {} does not leave", way.because),
                    packet: refused.class.packet(self.space).to_string(),
                    decided: self.fate(refused),
                    assumed: assumed(refused),
                });
            }
        }
        None
    }

    /// Every pair of interfaces a class crosses between, in order.
    fn pairs(&self, class: &Class) -> Vec<(Interface, Interface)> {
        let mut pairs = Vec::new();
        for from in class.atoms(Dimension::InputInterface).iter() {
            for to in class.atoms(Dimension::OutputInterface).iter() {
                pairs.push((self.space.interface_at(from), self.space.interface_at(to)));
            }
        }
        pairs
    }

    /// Where an outcome's fate was decided, as a finding says it: for one
    /// accepted, the last rule that accepted it.
    fn fate(&self, outcome: &Outcome) -> String {
        match &outcome.fate {
            Fate::Accepted => outcome.trail.accepted_by.last().map_or_else(
                || "accepted through every chain's policy".to_owned(),
                |place| format!("accepted {}", self.at(place)),
            ),
            Fate::Dropped(place) => format!("dropped {}", self.at(place)),
            Fate::Proxied(place) => format!("taken by the SYN proxy {}", self.at(place)),
        }
    }

    /// A place as a finding says it: `at line 140 (<rule>)`, or `by the
    /// policy of the chain input`.
    fn at(&self, place: &Place) -> String {
        let (table, chain) = self.evaluation.chain(place);
        match self.evaluation.rule(place) {
            Some(rule) => {
                let why = rule
                    .comment
                    .as_ref()
                    .map_or_else(String::new, |comment| format!(" # {comment}"));
                format!(
                    "at line {} of the ruleset (`{}`{why})",
                    rule.line, rule.text
                )
            }
            None => format!(
                "by the policy of the chain {} of the table {table}",
                chain.name
            ),
        }
    }
}

/// What an outcome's path assumed, as a finding says it.
fn assumed(outcome: &Outcome) -> Vec<String> {
    outcome
        .trail
        .assumed
        .iter()
        .map(|assumption| match assumption {
            Assumption::Listed {
                set, field, held, ..
            } => format!(
                "the set {set}, filled at run time, {} its {}",
                if *held { "holds" } else { "does not hold" },
                field.word()
            ),
            Assumption::Loaded { line, matched } => format!(
                "the limit at line {line} {}",
                if *matched {
                    "matches"
                } else {
                    "does not match"
                }
            ),
            Assumption::Carried { line, matched } => format!(
                "what the packet carries {} the value line {line} compares it with",
                if *matched { "is" } else { "is not" }
            ),
        })
        .collect()
}
