// SPDX-License-Identifier: Apache-2.0

//! A rule's flows, made from its text (roadmap M5.255, brief item 2): one
//! flow that satisfies every condition the rule states, and near misses
//! that each break exactly one -- a byte of a content changed, a content
//! one byte outside its window, a negated content present, `isdataat` or
//! `bsize` broken, the content in another buffer, the other direction, a
//! port or an address outside the header's, a connection never
//! established. Beside them a variant whose verdict the language decides
//! otherwise: the payload cut over two segments, which a rule of the
//! stream still raises and a rule of the packet does not.
//!
//! **The verdicts come from the documentation, never from an engine:** a
//! case's buffers are made to hold or not, and each is held to the
//! documentation's meaning ([`meaning`]) before its flow is written; a
//! case where the two disagree is never written.
//!
//! **What the generator cannot satisfy is said:** a protocol, a buffer, a
//! keyword or a condition it makes no flow for refuses the rule whole with
//! [`Unsatisfied`], whose word the corpus counts, as the reader's refusals
//! are counted. Carried now: the protocols `tcp`, `tcp-pkt`, `tcp-stream`,
//! `ip` (as TCP), `udp`, `http` and `http1`, `dns`, `tls`; the payload,
//! HTTP's request and answer buffers of one value, `file.data`,
//! `dns.query`, `tls.sni`, `tls.cert_subject` and `tls.cert_issuer`;
//! `content` with every modifier, `isdataat`, `bsize`, the transforms
//! `dotprefix`, `to_lowercase`, `strip_whitespace` and `url_decode`;
//! `byte_test` (but `^`, `dce` and a variable's number); `flow` but
//! `not_established` and `only_frag`; `dsize`; `flowbits` that set,
//! unset, toggle or test a bit unset, and `isset` where a partner of the
//! rule's set sets the bit; `threshold` of type `limit`.
//!
//! **A bit a rule tests is set by its partner** ([`synthesise_with`]): the
//! flow carries first a transaction that raises a rule of the set which
//! sets the bit (a `noalert` one too), then the rule's own; the near miss
//! `unset` is the same flow without the partner's transaction. A partner
//! is taken only where its carrier is the rule's, its header holds for the
//! flow's ends, and -- over TCP's stream -- it sends on the other side, so
//! that what the rule's stream holds is the rule's bytes alone; TLS, of
//! one handshake per connection, takes none. No other rule of the set may
//! change the bit on the rule's flow: one that unsets a bit the rule needs
//! or sets one it needs unset, and that may raise on the flow, refuses the
//! rule; one that sets the bit and may raise on the flow without the
//! partner leaves `unset` out.
//!
//! **What the generator leaves to no reading:** a flow over UDP that the
//! rule asks established carries an empty datagram each way first, a DNS
//! one a question and answer of another name (Suricata 8, "Flow Keywords":
//! established once both ends sent); a request's target a server's
//! normalising may change is not written (`http.uri` is the normalised
//! target); two buffers of one field (`http.uri` and `http.uri.raw`) refuse
//! the rule; a content's place by `within` is laid where both readings of
//! it agree ([`meaning::Within`]); the payload cut over two segments is
//! raised by a rule of packets where one part alone holds.

pub mod buffer;
pub mod meaning;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use atomos_intrusion_rules::{
    Addresses, BitCommand, Buffer, Comparison, Condition, Direction, Establishment, FlowDirection,
    Flowbits, FragmentReassembly, Inspection, Match, Ports, Protocol, Rule, Side as BufferSide,
    StreamReassembly, Test, ThresholdMode, Transform,
};
use atomos_packet::frame::{Network, Transport};
use atomos_syscall_process::random::Seeded;

use self::buffer::{Kind, Unmade, breaches, made, untransformed};
use crate::capture::Capture;
use crate::flow::{Addresses as Pair, Endpoints, Side};
use crate::tcp::{Checksum, Connection, Segment, WINDOW};
use crate::{dns, http, tls, udp};

/// What an engine is to do with a case: raise the rule, or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Verdict {
    /// The rule is raised.
    Alert,
    /// The rule is not raised.
    Silent,
}

impl Verdict {
    /// The word the manifest writes it with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Alert => "alert",
            Self::Silent => "silent",
        }
    }
}

/// One case: its name among the rule's cases, its verdict and its flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Case {
    /// Its name: `positive`, or what was broken or changed.
    pub name: String,
    /// What an engine is to do with it.
    pub expected: Verdict,
    /// Its flow.
    pub capture: Capture,
}

/// A rule's cases.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Synthesis {
    /// The flow that satisfies every condition: [`Verdict::Alert`].
    pub positive: Case,
    /// The flows that each break one condition: [`Verdict::Silent`].
    pub near_misses: Vec<Case>,
    /// The flows the language decides by a condition beside the rule's
    /// own: the payload cut over two segments.
    pub variants: Vec<Case>,
}

impl Synthesis {
    /// Every case, the positive first.
    pub fn cases(&self) -> impl Iterator<Item = &Case> {
        std::iter::once(&self.positive)
            .chain(&self.near_misses)
            .chain(&self.variants)
    }
}

atomos_error::error! {
    /// Why the generator makes no flow for a rule.
    #[derive(Debug, Clone, PartialEq, Eq, Hash)]
    pub enum Unsatisfied {
        /// A protocol of the header no flow is made of.
        #[error("protocol {0} is not made by the generator")]
        Protocol(&'static str),
        /// A buffer no flow is made to carry.
        #[error("buffer {0} is not made by the generator")]
        Buffer(&'static str),
        /// A keyword or a value of one no flow is made for.
        #[error("{0} is not made by the generator")]
        Keyword(&'static str),
        /// A buffer whose matches no bytes were made for.
        #[error("the {buffer} buffer is not made: {why}")]
        Unmade {
            /// The buffer.
            buffer: &'static str,
            /// Why.
            why: Unmade,
        },
        /// Addresses of the header between which no flow is made.
        #[error("the header's {0} addresses hold no address of one family with the other's")]
        Addresses(&'static str),
        /// A buffer made that the documentation's meaning does not hold in.
        #[error("the {0} buffer made does not hold as the documentation reads it")]
        Unsettled(&'static str),
        /// Bytes the protocol's writer refuses to carry in that buffer.
        #[error("the {0} buffer made is not one the protocol carries")]
        Uncarried(&'static str),
    }
}

impl Unsatisfied {
    /// The word the corpus counts the rule by: what was not satisfied,
    /// without the rule's own bytes.
    #[must_use]
    pub fn word(&self) -> String {
        match self {
            Self::Protocol(protocol) => format!("protocol {protocol}"),
            Self::Buffer(buffer) => format!("buffer {buffer}"),
            Self::Keyword(keyword)
            | Self::Unmade {
                why: Unmade::Keyword(keyword),
                ..
            } => format!("keyword {keyword}"),
            Self::Unmade {
                why: Unmade::Variable,
                ..
            } => "variable".to_owned(),
            Self::Unmade {
                why: Unmade::Conflict(_),
                ..
            } => "conflicting conditions".to_owned(),
            Self::Addresses(_) => "addresses".to_owned(),
            Self::Unsettled(_) => "unsettled".to_owned(),
            Self::Uncarried(buffer) => format!("uncarried {buffer}"),
        }
    }
}

/// What carries the rule's buffers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Carrier {
    /// TCP's stream and its packets.
    Stream,
    /// TCP's packets alone (`tcp-pkt`, `no_stream`).
    Packet,
    /// UDP's datagrams.
    Datagram,
    /// HTTP/1.1 over TCP.
    Http,
    /// DNS over UDP.
    Dns,
    /// TLS 1.2 over TCP.
    Tls,
}

impl Carrier {
    /// The server's port where the header names none.
    const fn port(self) -> u16 {
        match self {
            Self::Stream | Self::Packet | Self::Datagram => 8_080,
            Self::Http => 80,
            Self::Dns => 53,
            Self::Tls => 443,
        }
    }
}

/// A rule read for its flows.
#[derive(Debug, Clone)]
struct Plan {
    carrier: Carrier,
    /// Who sends what the rule inspects.
    sender: Side,
    /// Whether the rule asks the flow established.
    established: bool,
    /// The inspections, with `dsize` as the payload's `bsize`.
    inspections: Vec<Inspection>,
    /// Each inspection's kind and the filler it was made with.
    kinds: Vec<(Kind, u8)>,
    /// The rule's sender's and receiver's addresses and ports.
    sender_address: IpAddr,
    receiver_address: IpAddr,
    sender_port: u16,
    receiver_port: u16,
    /// The bits the rule tests set (`isset`), any of which serves.
    needs: Vec<String>,
    /// The bits it tests unset (`isnotset`).
    forbids: Vec<String>,
    /// The partner whose transaction sets a bit the rule tests, sent first.
    partner: Option<Box<Partner>>,
}

/// A partner's transaction: its plan and its buffers' bytes.
#[derive(Debug, Clone)]
struct Partner {
    plan: Plan,
    raws: Vec<Vec<u8>>,
}

/// A flow's shape beside its buffers: who opened it, whether it was
/// opened, and whether the payload is cut.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Shape {
    /// Whether the rule's sender opened the connection (the client).
    sender_opened: bool,
    /// Whether the handshake is written.
    handshake: bool,
    /// Where the payload is cut into two segments.
    cut: Option<usize>,
    /// The ports and addresses: the plan's, or one changed.
    sender_address: IpAddr,
    receiver_address: IpAddr,
    sender_port: u16,
    receiver_port: u16,
}

/// The cases of `rule`, its flows' numbers drawn from `seed`; a rule that
/// tests a bit set is refused, as no partner sets it.
///
/// # Errors
///
/// [`Unsatisfied`]: the rule asks what the generator makes no flow for.
pub fn synthesise(rule: &Rule, seed: u64) -> Result<Synthesis, Unsatisfied> {
    synthesise_with(rule, &[], seed)
}

/// The cases of `rule` among `partners`, its set: a bit `rule` tests set
/// is set first by the transaction of the first partner that sets it and
/// whose flow the generator makes on the rule's.
///
/// # Errors
///
/// [`Unsatisfied`]: the rule asks what the generator makes no flow for,
/// or no partner sets a bit it tests.
pub fn synthesise_with(
    rule: &Rule,
    partners: &[Rule],
    seed: u64,
) -> Result<Synthesis, Unsatisfied> {
    let mut plan = plan(rule, seed, false)?;
    let raws = raws(&plan)?;
    let shape = plan.shape();
    if !plan.needs.is_empty() {
        plan.partner = Some(Box::new(partner(rule, &plan, &shape, partners, seed)?));
    }
    let capture = write(&plan, &raws, &shape, seed)?;
    // No other rule of the set may change a bit the rule tests on its
    // flow: one that unsets or toggles a bit it needs, or sets one it
    // needs unset.
    let carried = carried(&capture);
    let tested = !plan.needs.is_empty() || !plan.forbids.is_empty();
    let others = partners.iter().filter(|other| tested && !same(other, rule));
    for other in others {
        let clears = commands(other, &[BitCommand::Unset, BitCommand::Toggle])
            .any(|name| plan.needs.contains(name));
        let spoils = commands(other, &[BitCommand::Set, BitCommand::Toggle])
            .any(|name| plan.forbids.contains(name));
        if (clears || spoils) && may_raise(other, &carried) {
            return Err(Unsatisfied::Keyword(if clears {
                "flowbits:unset by another rule"
            } else {
                "flowbits:isnotset"
            }));
        }
    }
    let positive = Case {
        name: "positive".to_owned(),
        expected: Verdict::Alert,
        capture,
    };
    let mut near_misses = buffer_misses(&plan, &raws, &shape, seed);
    near_misses.extend(flow_misses(rule, &plan, &raws, &shape, seed));
    near_misses.extend(unset(rule, &plan, &raws, &shape, partners, seed));
    Ok(Synthesis {
        positive,
        near_misses,
        variants: split(&plan, &raws, &shape, seed).into_iter().collect(),
    })
}

/// A near miss: `name`, silent, of `capture`.
const fn silent(name: String, capture: Capture) -> Case {
    Case {
        name,
        expected: Verdict::Silent,
        capture,
    }
}

/// The near misses of the plan's buffers: each condition of each broken
/// alone, and an HTTP buffer's bytes carried in another.
fn buffer_misses(plan: &Plan, raws: &[Vec<u8>], shape: &Shape, seed: u64) -> Vec<Case> {
    let mut near_misses = Vec::new();
    for (index, inspection) in plan.inspections.iter().enumerate() {
        let (kind, filler) = plan.kinds[index];
        for breach in breaches(inspection) {
            let Ok(bytes) = made(inspection, kind, filler, Some(breach)) else {
                continue;
            };
            let raw = untransformed(&inspection.transforms, &bytes);
            if meaning::holds(&inspection.transforms, &inspection.matches, &raw) != Ok(false) {
                continue;
            }
            let mut broken = raws.to_vec();
            broken[index] = raw;
            if let Ok(capture) = write(plan, &broken, shape, seed) {
                near_misses.push(silent(
                    format!("{}-{}", word(inspection), breach.word()),
                    capture,
                ));
            }
        }
        // The buffer's bytes carried elsewhere, the buffer itself left
        // with its filler alone.
        if plan.carrier == Carrier::Http
            && let Some(elsewhere) = elsewhere(inspection.buffer)
            && !plan.inspections.iter().any(|one| one.buffer == elsewhere)
        {
            let left = vec![filler; 1];
            if meaning::holds(&inspection.transforms, &inspection.matches, &left) == Ok(false) {
                let mut moved = raws.to_vec();
                moved[index] = left;
                moved.push(raws[index].clone());
                let mut inspections = plan.inspections.clone();
                inspections.push(Inspection {
                    buffer: elsewhere,
                    transforms: Vec::new(),
                    matches: Vec::new(),
                });
                let shifted = Plan {
                    inspections,
                    kinds: plan.kinds.iter().copied().chain([(kind, filler)]).collect(),
                    ..plan.clone()
                };
                if let Ok(capture) = write(&shifted, &moved, shape, seed) {
                    near_misses.push(silent(format!("{}-elsewhere", word(inspection)), capture));
                }
            }
        }
    }
    near_misses
}

/// The near misses of the flow beside its buffers: a port or an address
/// outside the header's, the other direction, a connection never
/// established, the bit the rule tests left unset.
fn flow_misses(rule: &Rule, plan: &Plan, raws: &[Vec<u8>], shape: &Shape, seed: u64) -> Vec<Case> {
    let shape = *shape;
    let mut changed = vec![
        (
            "destination-port",
            outside_port(&rule.destination_ports).map(|port| Shape {
                receiver_port: port,
                ..shape
            }),
        ),
        (
            "source-port",
            outside_port(&rule.source_ports).map(|port| Shape {
                sender_port: port,
                ..shape
            }),
        ),
        (
            "destination-address",
            outside_address(&rule.destination, shape.receiver_address).map(|address| Shape {
                receiver_address: address,
                ..shape
            }),
        ),
        (
            "source-address",
            outside_address(&rule.source, shape.sender_address).map(|address| Shape {
                sender_address: address,
                ..shape
            }),
        ),
    ];
    // The other direction: the rule's sender is the end that was opened
    // to, its addresses and ports kept.
    if direction(rule).is_some() && matches!(plan.carrier, Carrier::Stream | Carrier::Packet) {
        changed.push((
            "direction",
            Some(Shape {
                sender_opened: !shape.sender_opened,
                ..shape
            }),
        ));
    }
    // A connection never established: the data without a handshake, which
    // a reader that takes no flow up in its middle never establishes. Over
    // UDP a partner sending from the other end establishes the flow itself
    // (both ends sent): there is no such case.
    let partner_answers = plan
        .partner
        .as_ref()
        .is_some_and(|partner| partner.plan.sender != plan.sender);
    if plan.established
        && plan.carrier != Carrier::Dns
        && !(plan.carrier == Carrier::Datagram && partner_answers)
    {
        changed.push((
            "unestablished",
            Some(Shape {
                handshake: false,
                ..shape
            }),
        ));
    }
    changed
        .into_iter()
        .filter_map(|(name, changed)| {
            let capture = write(plan, raws, &changed?, seed).ok()?;
            Some(silent(name.to_owned(), capture))
        })
        .collect()
}

/// The bit the rule tests left unset: the flow without its partner --
/// where no rule of the set that sets the bit may raise on it.
fn unset(
    rule: &Rule,
    plan: &Plan,
    raws: &[Vec<u8>],
    shape: &Shape,
    partners: &[Rule],
    seed: u64,
) -> Option<Case> {
    plan.partner.as_ref()?;
    let alone = Plan {
        partner: None,
        ..plan.clone()
    };
    let capture = write(&alone, raws, shape, seed).ok()?;
    let carried = carried(&capture);
    let set_here = partners.iter().any(|other| {
        !same(other, rule)
            && commands(other, &[BitCommand::Set, BitCommand::Toggle])
                .any(|name| plan.needs.contains(name))
            && may_raise(other, &carried)
    });
    (!set_here).then(|| silent("unset".to_owned(), capture))
}

/// Whether `one` and `other` are the same rule: the same gid and sid.
fn same(one: &Rule, other: &Rule) -> bool {
    (one.gid, one.sid) == (other.gid, other.sid)
}

/// The bits `rule` names by one of `kinds` of command.
fn commands<'a>(rule: &'a Rule, kinds: &'a [BitCommand]) -> impl Iterator<Item = &'a String> {
    rule.conditions
        .iter()
        .flat_map(move |condition| match condition {
            Condition::Flowbits(Flowbits::Command { command, names })
                if kinds.contains(command) =>
            {
                names.as_slice()
            }
            _ => &[],
        })
}

/// What the flow of `capture` carries: each TCP segment's and UDP
/// datagram's data, in the order of the frames.
fn carried(capture: &Capture) -> Vec<u8> {
    let mut bytes = Vec::new();
    for frame in capture.frames() {
        let Some(walked) = atomos_packet::frame::walk(&frame.bytes) else {
            continue;
        };
        let data = match walked.network {
            Network::Ipv4(_, Transport::Tcp(segment))
            | Network::Ipv6(_, Transport::Tcp(segment)) => segment.data,
            Network::Ipv4(_, Transport::Udp(datagram))
            | Network::Ipv6(_, Transport::Udp(datagram)) => datagram.data,
            _ => continue,
        };
        bytes.extend_from_slice(data);
    }
    bytes
}

/// Whether `other` may raise on a flow that carries `carried` -- false
/// only where a content it asks for, in a buffer the generator's flows
/// carry as their bytes travel, is nowhere in them: neither as it is nor
/// percent-decoded, its letters of either case. A buffer the wire holds in
/// another form (DNS's names travel as labels, a certificate's subject as
/// DER) and a transform but `to_lowercase` leave the answer "may".
fn may_raise(other: &Rule, carried: &[u8]) -> bool {
    let lowered = carried.to_ascii_lowercase();
    let decoded = meaning::decoded(carried).to_ascii_lowercase();
    let absent = |pattern: &[u8]| {
        let pattern = pattern.to_ascii_lowercase();
        !contains(&lowered, &pattern) && !contains(&decoded, &pattern)
    };
    !other.inspections.iter().any(|inspection| {
        travels_plain(inspection.buffer)
            && inspection
                .transforms
                .iter()
                .all(|transform| *transform == Transform::ToLowercase)
            && inspection.matches.iter().any(|one| match one {
                Match::Content(content) if !content.negated && !content.pattern.is_empty() => {
                    absent(&content.pattern)
                }
                _ => false,
            })
    })
}

/// Whether `haystack` holds `needle` somewhere.
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    needle.is_empty()
        || haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// Whether the generator's flows carry `buffer`'s bytes as they travel.
const fn travels_plain(buffer: Buffer) -> bool {
    matches!(
        buffer,
        Buffer::Payload
            | Buffer::HttpUri
            | Buffer::HttpUriRaw
            | Buffer::HttpHost
            | Buffer::HttpHostRaw
            | Buffer::HttpMethod
            | Buffer::HttpStatCode
            | Buffer::HttpUserAgent
            | Buffer::HttpCookie
            | Buffer::HttpContentType
            | Buffer::HttpReferer
            | Buffer::HttpAccept
            | Buffer::HttpAcceptEnc
            | Buffer::HttpAcceptLang
            | Buffer::HttpConnection
            | Buffer::HttpServer
            | Buffer::HttpLocation
            | Buffer::HttpRequestBody
            | Buffer::FileData
            | Buffer::TlsSni
    )
}

/// The payload cut inside its first content: the stream holds it whole,
/// each packet a part -- raised by a rule of packets only where one part
/// alone holds.
fn split(plan: &Plan, raws: &[Vec<u8>], shape: &Shape, seed: u64) -> Option<Case> {
    let cut = cut(plan)?;
    // A rule of packets is raised where one of the two holds alone.
    let payload = plan
        .inspections
        .iter()
        .position(|inspection| inspection.buffer == Buffer::Payload)?;
    let inspection = plan.inspections.get(payload)?;
    let (head, tail) = raws.get(payload)?.split_at_checked(cut)?;
    let alone = [head, tail].into_iter().any(|piece| {
        meaning::holds(&inspection.transforms, &inspection.matches, piece) == Ok(true)
    });
    let expected = if plan.carrier == Carrier::Stream || alone {
        Verdict::Alert
    } else {
        Verdict::Silent
    };
    let split = Shape {
        cut: Some(cut),
        ..*shape
    };
    let capture = write(plan, raws, &split, seed).ok()?;
    Some(Case {
        name: "split".to_owned(),
        expected,
        capture,
    })
}

impl Plan {
    /// The shape the rule asks for.
    const fn shape(&self) -> Shape {
        Shape {
            sender_opened: matches!(self.sender, Side::Client),
            handshake: true,
            cut: None,
            sender_address: self.sender_address,
            receiver_address: self.receiver_address,
            sender_port: self.sender_port,
            receiver_port: self.receiver_port,
        }
    }
}

/// The bytes the traffic carries for each of `plan`'s buffers.
fn raws(plan: &Plan) -> Result<Vec<Vec<u8>>, Unsatisfied> {
    plan.inspections
        .iter()
        .zip(&plan.kinds)
        .map(|(inspection, (kind, filler))| {
            let bytes =
                made(inspection, *kind, *filler, None).map_err(|why| unmade(inspection, why))?;
            Ok(untransformed(&inspection.transforms, &bytes))
        })
        .collect()
}

/// The bits `rule` sets.
fn sets(rule: &Rule) -> impl Iterator<Item = &String> {
    rule.conditions
        .iter()
        .flat_map(|condition| match condition {
            Condition::Flowbits(Flowbits::Command {
                command: BitCommand::Set,
                names,
            }) => names.as_slice(),
            _ => &[],
        })
}

/// The first of `partners` that sets a bit `plan` needs and no bit it
/// tests unset, made on its carrier, its header holding for the ends of
/// `shape`, sending over TCP's stream on the other side, and whose
/// transaction alone `rule` cannot raise on.
fn partner(
    rule: &Rule,
    plan: &Plan,
    shape: &Shape,
    partners: &[Rule],
    seed: u64,
) -> Result<Partner, Unsatisfied> {
    let (client, server) = ends(shape);
    partners
        .iter()
        .filter(|candidate| {
            sets(candidate).any(|name| plan.needs.contains(name))
                && !sets(candidate).any(|name| plan.forbids.contains(name))
        })
        .find_map(|candidate| {
            let theirs = self::plan(candidate, seed, true).ok()?;
            let usable = theirs.carrier == plan.carrier
                && theirs.carrier != Carrier::Tls
                && theirs.needs.is_empty()
                && !(theirs.carrier == Carrier::Stream && theirs.sender == plan.sender);
            let (from, to) = match theirs.sender {
                Side::Client => (client, server),
                Side::Server => (server, client),
            };
            let forward = |from: (IpAddr, u16), to: (IpAddr, u16)| {
                candidate.source.holds(from.0)
                    && candidate.source_ports.holds(from.1)
                    && candidate.destination.holds(to.0)
                    && candidate.destination_ports.holds(to.1)
            };
            let holds = forward(from, to)
                || (candidate.direction == Direction::Either && forward(to, from));
            if !(usable && holds) {
                return None;
            }
            let raws = raws(&theirs).ok()?;
            // The partner's transaction alone must not raise the rule: else
            // a near miss of the rule's own bytes would still raise it.
            let alone = write(&theirs, &raws, &theirs.shape(), seed).ok()?;
            if may_raise(rule, &carried(&alone)) {
                return None;
            }
            Some(Partner { plan: theirs, raws })
        })
        .ok_or(Unsatisfied::Keyword("flowbits:isset"))
}

/// The client's and the server's address and port in a flow of `shape`.
const fn ends(shape: &Shape) -> ((IpAddr, u16), (IpAddr, u16)) {
    let sender = (shape.sender_address, shape.sender_port);
    let receiver = (shape.receiver_address, shape.receiver_port);
    if shape.sender_opened {
        (sender, receiver)
    } else {
        (receiver, sender)
    }
}

/// A buffer's name, for a case's.
const fn word(inspection: &Inspection) -> &'static str {
    inspection.buffer.word()
}

/// The refusal of `inspection` for `why`.
const fn unmade(inspection: &Inspection, why: Unmade) -> Unsatisfied {
    Unsatisfied::Unmade {
        buffer: inspection.buffer.word(),
        why,
    }
}

/// The buffer of no lead filled with what any buffer carries.
const PLAIN: Kind = Kind {
    lead: b"",
    fillers: b"_~#",
    binary: true,
    named: false,
};

/// The flow direction `rule` names, where it names one.
fn direction(rule: &Rule) -> Option<FlowDirection> {
    rule.conditions
        .iter()
        .find_map(|condition| match condition {
            Condition::Flow(flow) => flow.direction,
            _ => None,
        })
}

/// What a rule's conditions ask of its flow.
struct Conditions {
    /// Whether the flow is to be established.
    established: bool,
    /// The direction `flow` names, if it names one.
    flow_direction: Option<FlowDirection>,
    /// Whether `flow:no_stream` makes the rule one of packets.
    unreassembled: bool,
    /// The payload's size `dsize` asks.
    payload_size: Option<Comparison>,
    /// The bits tested set, any of which serves.
    needs: Vec<String>,
    /// The bits tested unset.
    forbids: Vec<String>,
}

/// What `rule`'s conditions ask of a flow of `carrier`; as a `partner`,
/// `flowbits:noalert` too.
fn conditions(rule: &Rule, carrier: Carrier, partner: bool) -> Result<Conditions, Unsatisfied> {
    let mut asked = Conditions {
        established: false,
        flow_direction: None,
        unreassembled: false,
        payload_size: None,
        needs: Vec::new(),
        forbids: Vec::new(),
    };
    for condition in &rule.conditions {
        match condition {
            Condition::Flow(flow) => {
                asked.flow_direction = flow.direction;
                match flow.establishment {
                    Some(Establishment::NotEstablished) => {
                        return Err(Unsatisfied::Keyword("flow:not_established"));
                    }
                    Some(Establishment::Established) => asked.established = true,
                    Some(Establishment::Stateless) | None => {}
                }
                if flow.fragments == Some(FragmentReassembly::Reassembled) {
                    return Err(Unsatisfied::Keyword("flow:only_frag"));
                }
                asked.unreassembled |= flow.stream == Some(StreamReassembly::NotReassembled);
            }
            Condition::Flowbits(Flowbits::NoAlert) if !partner => {
                return Err(Unsatisfied::Keyword("flowbits:noalert"));
            }
            Condition::Flowbits(Flowbits::NoAlert) => {}
            Condition::Flowbits(Flowbits::Command { command, names }) => match command {
                BitCommand::IsSet if !asked.needs.is_empty() => {
                    return Err(Unsatisfied::Keyword("flowbits:isset twice"));
                }
                BitCommand::IsSet => asked.needs.clone_from(names),
                BitCommand::IsNotSet => asked.forbids.extend(names.iter().cloned()),
                BitCommand::Set | BitCommand::Unset | BitCommand::Toggle => {}
            },
            Condition::Test(Test::PayloadSize(comparison))
                if matches!(
                    carrier,
                    Carrier::Stream | Carrier::Packet | Carrier::Datagram
                ) =>
            {
                asked.payload_size = Some(*comparison);
            }
            Condition::Test(_) => return Err(Unsatisfied::Keyword("a test of one value")),
            Condition::Xbits(_) => return Err(Unsatisfied::Keyword("xbits")),
            Condition::Flowint(_) => return Err(Unsatisfied::Keyword("flowint")),
            Condition::StreamSize(_) => return Err(Unsatisfied::Keyword("stream_size")),
            Condition::AppLayerProtocol(_) => {
                return Err(Unsatisfied::Keyword("app-layer-protocol"));
            }
            Condition::AppLayerEvent(_) => return Err(Unsatisfied::Keyword("app-layer-event")),
            Condition::TcpFlags(_) => return Err(Unsatisfied::Keyword("flags")),
            Condition::IpProtocol(_) => return Err(Unsatisfied::Keyword("ip_proto")),
        }
    }
    Ok(asked)
}

/// `rule` read for its flows; as a `partner`, one raising no alert too.
fn plan(rule: &Rule, seed: u64, partner: bool) -> Result<Plan, Unsatisfied> {
    if !rule.alerts && !partner {
        return Err(Unsatisfied::Keyword("noalert"));
    }
    if rule
        .threshold
        .is_some_and(|threshold| threshold.mode != ThresholdMode::Limit)
    {
        return Err(Unsatisfied::Keyword("threshold"));
    }
    if rule.detection_filter.is_some() {
        return Err(Unsatisfied::Keyword("detection_filter"));
    }
    let mut carrier = match rule.protocol {
        Protocol::Tcp | Protocol::TcpStream | Protocol::Ip => Carrier::Stream,
        Protocol::TcpPacket => Carrier::Packet,
        Protocol::Udp => Carrier::Datagram,
        Protocol::Http | Protocol::Http1 => Carrier::Http,
        Protocol::Dns => Carrier::Dns,
        Protocol::Tls => Carrier::Tls,
        other => return Err(Unsatisfied::Protocol(other.word())),
    };
    let Conditions {
        established,
        flow_direction,
        unreassembled,
        payload_size,
        needs,
        forbids,
    } = conditions(rule, carrier, partner)?;
    if unreassembled && carrier == Carrier::Stream {
        carrier = Carrier::Packet;
    }
    // A packet's size is the payload's `bsize`; it makes the rule one of
    // packets.
    let mut inspections = rule.inspections.clone();
    if let Some(comparison) = payload_size {
        if carrier == Carrier::Stream {
            carrier = Carrier::Packet;
        }
        match inspections
            .iter_mut()
            .find(|inspection| inspection.buffer == Buffer::Payload)
        {
            Some(payload) => payload.matches.push(Match::Size(comparison)),
            None => inspections.push(Inspection {
                buffer: Buffer::Payload,
                transforms: Vec::new(),
                matches: vec![Match::Size(comparison)],
            }),
        }
    }
    let mut inspected = Vec::new();
    let mut kinds = Vec::new();
    for inspection in &inspections {
        if inspected.contains(&inspection.buffer) {
            return Err(Unsatisfied::Keyword("a buffer inspected twice"));
        }
        inspected.push(inspection.buffer);
        let kind = kind(carrier, inspection.buffer)
            .ok_or(Unsatisfied::Buffer(inspection.buffer.word()))?;
        kinds.push((kind, filler(inspection, kind)?));
    }
    // Who sends: the direction the rule names, else the side of its
    // buffers, else the client.
    let sender = match flow_direction {
        Some(FlowDirection::ToClient) => Side::Server,
        None if inspections
            .iter()
            .any(|inspection| inspection.buffer.side() == BufferSide::Response) =>
        {
            Side::Server
        }
        Some(FlowDirection::ToServer) | None => Side::Client,
    };
    // Two buffers of one field: the flow carries one of them.
    let has = |buffer: Buffer| inspections.iter().any(|one| one.buffer == buffer);
    if (has(Buffer::HttpUri) && has(Buffer::HttpUriRaw))
        || (has(Buffer::HttpHost) && has(Buffer::HttpHostRaw))
        || (sender == Side::Client && has(Buffer::FileData) && has(Buffer::HttpRequestBody))
    {
        return Err(Unsatisfied::Keyword("two buffers of one field"));
    }
    let (sender_address, receiver_address) = addresses(rule)?;
    let mut stream = Seeded::new(seed);
    let ephemeral = 49_152 + u16::try_from(stream.up_to(16_383)).unwrap_or(0);
    let (client_default, server_default) = (ephemeral, carrier.port());
    let (sender_default, receiver_default) = match sender {
        Side::Client => (client_default, server_default),
        Side::Server => (server_default, client_default),
    };
    Ok(Plan {
        carrier,
        sender,
        established,
        inspections,
        kinds,
        sender_address,
        receiver_address,
        sender_port: port(&rule.source_ports, sender_default),
        receiver_port: port(&rule.destination_ports, receiver_default),
        needs,
        forbids,
        partner: None,
    })
}

/// The kind of `buffer` carried by `carrier`; none where it carries no
/// such buffer.
const fn kind(carrier: Carrier, buffer: Buffer) -> Option<Kind> {
    const NAME: Kind = Kind {
        lead: b"",
        fillers: b"abc",
        binary: false,
        named: true,
    };
    const VALUE: Kind = Kind {
        lead: b"",
        fillers: b"_~x",
        binary: false,
        named: false,
    };
    const PATH: Kind = Kind {
        lead: b"/",
        fillers: b"_~x",
        binary: false,
        named: false,
    };
    const TOKEN: Kind = Kind {
        lead: b"",
        fillers: b"XYZ",
        binary: false,
        named: false,
    };
    const CODE: Kind = Kind {
        lead: b"",
        fillers: b"2045",
        binary: false,
        named: false,
    };
    const DISTINGUISHED: Kind = Kind {
        lead: b"CN=",
        fillers: b"abc",
        binary: false,
        named: false,
    };
    match (carrier, buffer) {
        (Carrier::Stream | Carrier::Packet | Carrier::Datagram, Buffer::Payload)
        | (Carrier::Http, Buffer::HttpRequestBody | Buffer::FileData) => Some(PLAIN),
        (Carrier::Http, Buffer::HttpUri | Buffer::HttpUriRaw) => Some(PATH),
        (Carrier::Http, Buffer::HttpHost | Buffer::HttpHostRaw)
        | (Carrier::Dns, Buffer::DnsQuery)
        | (Carrier::Tls, Buffer::TlsSni) => Some(NAME),
        (Carrier::Http, Buffer::HttpMethod) => Some(TOKEN),
        (Carrier::Http, Buffer::HttpStatCode) => Some(CODE),
        (
            Carrier::Http,
            Buffer::HttpUserAgent
            | Buffer::HttpCookie
            | Buffer::HttpContentType
            | Buffer::HttpReferer
            | Buffer::HttpAccept
            | Buffer::HttpAcceptEnc
            | Buffer::HttpAcceptLang
            | Buffer::HttpConnection
            | Buffer::HttpServer
            | Buffer::HttpLocation,
        ) => Some(VALUE),
        (Carrier::Tls, Buffer::TlsCertSubject | Buffer::TlsCertIssuer) => Some(DISTINGUISHED),
        _ => None,
    }
}

/// The first filler of `kind` that makes `inspection`'s buffer hold as the
/// documentation reads it.
fn filler(inspection: &Inspection, kind: Kind) -> Result<u8, Unsatisfied> {
    let mut last = None;
    for filler in kind.fillers {
        match made(inspection, kind, *filler, None) {
            Ok(bytes) => {
                let raw = untransformed(&inspection.transforms, &bytes);
                match meaning::holds(&inspection.transforms, &inspection.matches, &raw) {
                    Ok(true) => return Ok(*filler),
                    Ok(false) => last = Some(Unsatisfied::Unsettled(word(inspection))),
                    Err(unevaluated) => return Err(Unsatisfied::Keyword(unevaluated.0)),
                }
            }
            Err(why) => last = Some(unmade(inspection, why)),
        }
    }
    Err(last.unwrap_or(Unsatisfied::Unsettled(word(inspection))))
}

/// The header's first port, or `default` where it is any or holds it.
fn port(ports: &Ports, default: u16) -> u16 {
    match ports {
        Ports::Ranges(ranges) if !ports.holds(default) => {
            ranges.first().map_or(default, |(first, _)| *first)
        }
        _ => default,
    }
}

/// A port outside `ports`; none where they are any.
fn outside_port(ports: &Ports) -> Option<u16> {
    match ports {
        Ports::Any => None,
        Ports::Ranges(_) => [9, 1_234, 40_000, 65_000, 1]
            .into_iter()
            .chain(1..=u16::MAX)
            .find(|port| !ports.holds(*port)),
    }
}

/// Addresses a flow is made between, in the documentation's ranges where
/// a set holds one (RFC 5737, RFC 3849), the private ones next.
const CANDIDATES: [IpAddr; 10] = [
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
    IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
    IpAddr::V4(Ipv4Addr::new(203, 0, 113, 30)),
    IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10)),
    IpAddr::V4(Ipv4Addr::new(172, 16, 0, 10)),
    IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0x20)),
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x10)),
];

/// An address of `set` of `ipv4`'s family, other than `not`: a candidate
/// where the set holds one, else the first host of its first prefix of
/// the family.
fn address_in(set: &Addresses, ipv4: bool, not: Option<IpAddr>) -> Option<IpAddr> {
    let family = |address: &IpAddr| address.is_ipv4() == ipv4;
    CANDIDATES
        .into_iter()
        .filter(family)
        .find(|address| set.holds(*address) && Some(*address) != not)
        .or_else(|| match set {
            Addresses::Any => None,
            Addresses::Prefixes(prefixes) => prefixes
                .iter()
                .map(|prefix| first_host(prefix.network().address(), prefix.length()))
                .filter(family)
                .find(|address| Some(*address) != not),
        })
}

/// The first host of the prefix `length` bits long whose network address
/// is `network`: the address after it, as the network's own is no host's
/// -- IPv4's (RFC 919), IPv6's the Subnet-Router anycast address (RFC 4291
/// section 2.6.1) -- except in a prefix of two addresses or one, where
/// every address is a host's (RFC 3021).
fn first_host(network: IpAddr, length: u8) -> IpAddr {
    let bits: u8 = if network.is_ipv4() { 32 } else { 128 };
    if bits.saturating_sub(length) < 2 {
        return network;
    }
    // The bits past the prefix are clear, and at least two: one more is
    // still within it.
    match network {
        IpAddr::V4(address) => IpAddr::V4(Ipv4Addr::from_bits(address.to_bits() + 1)),
        IpAddr::V6(address) => IpAddr::V6(Ipv6Addr::from_bits(address.to_bits() + 1)),
    }
}

/// The rule's sender's and receiver's addresses: of IPv4 where both sets
/// hold one, else of IPv6.
fn addresses(rule: &Rule) -> Result<(IpAddr, IpAddr), Unsatisfied> {
    for ipv4 in [true, false] {
        if let Some(source) = address_in(&rule.source, ipv4, None)
            && let Some(destination) = address_in(&rule.destination, ipv4, Some(source))
        {
            return Ok((source, destination));
        }
    }
    Err(Unsatisfied::Addresses("source and destination"))
}

/// An address of `like`'s family outside `set`; none where it is any.
fn outside_address(set: &Addresses, like: IpAddr) -> Option<IpAddr> {
    match set {
        Addresses::Any => None,
        Addresses::Prefixes(_) => CANDIDATES
            .into_iter()
            .chain([
                IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111)),
            ])
            .filter(|address| address.is_ipv4() == like.is_ipv4())
            .find(|address| !set.holds(*address) && *address != like),
    }
}

/// The header a buffer of HTTP's is carried in, where one is: the request
/// or the answer's own field of its name.
const fn field(buffer: Buffer) -> Option<&'static str> {
    match buffer {
        Buffer::HttpHost | Buffer::HttpHostRaw => Some("Host"),
        Buffer::HttpUserAgent => Some("User-Agent"),
        Buffer::HttpContentType => Some("Content-Type"),
        Buffer::HttpReferer => Some("Referer"),
        Buffer::HttpAccept => Some("Accept"),
        Buffer::HttpAcceptEnc => Some("Accept-Encoding"),
        Buffer::HttpAcceptLang => Some("Accept-Language"),
        Buffer::HttpConnection => Some("Connection"),
        Buffer::HttpServer => Some("Server"),
        Buffer::HttpLocation => Some("Location"),
        _ => None,
    }
}

/// Where a buffer of HTTP's bytes are carried instead, for the case that
/// breaks which buffer holds them: a header of no buffer's own for a
/// header's or a URI's, the request's body for the answer's.
const fn elsewhere(buffer: Buffer) -> Option<Buffer> {
    match buffer {
        Buffer::HttpUri
        | Buffer::HttpUriRaw
        | Buffer::HttpUserAgent
        | Buffer::HttpReferer
        | Buffer::HttpAccept
        | Buffer::HttpAcceptLang
        | Buffer::HttpHost
        | Buffer::HttpHostRaw => Some(Buffer::HttpRequestBody),
        Buffer::HttpServer | Buffer::HttpLocation => Some(Buffer::FileData),
        _ => None,
    }
}

/// Where the payload is cut for the split variant: inside the first
/// content of two bytes or more, of a payload of a TCP carrier.
fn cut(plan: &Plan) -> Option<usize> {
    if !matches!(plan.carrier, Carrier::Stream | Carrier::Packet) {
        return None;
    }
    let payload = plan
        .inspections
        .iter()
        .find(|inspection| inspection.buffer == Buffer::Payload)?;
    let (kind, filler) = plan.kinds.first().copied()?;
    let bytes = made(payload, kind, filler, None).ok()?;
    payload.matches.iter().find_map(|one| match one {
        Match::Content(content) if !content.negated && content.pattern.len() >= 2 => {
            let start = bytes
                .windows(content.pattern.len())
                .position(|window| window.eq_ignore_ascii_case(&content.pattern))?;
            Some(start + content.pattern.len() / 2)
        }
        _ => None,
    })
}

/// The bytes of `buffer` among the plan's, where it has them.
fn raw_of<'a>(plan: &Plan, raws: &'a [Vec<u8>], buffer: Buffer) -> Option<&'a [u8]> {
    plan.inspections
        .iter()
        .position(|inspection| inspection.buffer == buffer)
        .and_then(|at| raws.get(at))
        .map(Vec::as_slice)
}

/// The flow of `plan` carrying `raws`, of `shape`.
fn write(plan: &Plan, raws: &[Vec<u8>], shape: &Shape, seed: u64) -> Result<Capture, Unsatisfied> {
    let sender = if shape.sender_opened {
        Side::Client
    } else {
        Side::Server
    };
    let ((client, client_port), (server, server_port)) = ends(shape);
    let partner = plan.partner.as_deref();
    let pair = match (client, server) {
        (IpAddr::V4(client), IpAddr::V4(server)) => Pair::V4 { client, server },
        (IpAddr::V6(client), IpAddr::V6(server)) => Pair::V6 { client, server },
        _ => return Err(Unsatisfied::Addresses("source and destination")),
    };
    let endpoints = Endpoints::new(pair, client_port, server_port);
    let mut stream = Seeded::new(seed);
    match plan.carrier {
        Carrier::Stream | Carrier::Packet => {
            let payload = raw_of(plan, raws, Buffer::Payload).unwrap_or(b"atomos");
            let mut connection = opened(endpoints, &mut stream, shape.handshake);
            let largest = connection.maximum_segment();
            // A packet's payload is one segment: one longer than the
            // receiver takes is not made.
            if plan.carrier == Carrier::Packet && payload.len() > largest {
                return Err(Unsatisfied::Keyword("a packet's payload past one segment"));
            }
            if let Some(partner) = partner {
                let theirs =
                    raw_of(&partner.plan, &partner.raws, Buffer::Payload).unwrap_or(b"atomos");
                connection.send(partner.plan.sender, theirs);
            }
            match shape.cut {
                Some(cut) => {
                    let rest = payload.len().saturating_sub(cut);
                    let mut sizes = vec![cut];
                    sizes.extend(std::iter::repeat_n(largest, rest.div_ceil(largest.max(1))));
                    connection.send_in(sender, payload, &sizes);
                }
                None => connection.send(sender, payload),
            }
            connection.close();
            Ok(connection.into_capture())
        }
        Carrier::Datagram => {
            let payload = raw_of(plan, raws, Buffer::Payload).unwrap_or(b"atomos");
            let mut capture = Capture::new();
            // UDP's flow is established once both ends sent (Suricata 8,
            // "Flow Keywords"): an empty datagram each way first.
            if plan.established && shape.handshake {
                if plan.inspections.iter().any(|inspection| {
                    meaning::holds(&inspection.transforms, &inspection.matches, &[]) != Ok(false)
                }) {
                    return Err(Unsatisfied::Keyword("flow:established over UDP"));
                }
                udp::send(&mut capture, &endpoints, sender, &[]);
                udp::send(&mut capture, &endpoints, sender.other(), &[]);
            }
            if let Some(partner) = partner {
                let theirs =
                    raw_of(&partner.plan, &partner.raws, Buffer::Payload).unwrap_or(b"atomos");
                udp::send(&mut capture, &endpoints, partner.plan.sender, theirs);
            }
            udp::send(&mut capture, &endpoints, sender, payload);
            Ok(capture)
        }
        Carrier::Http => {
            if let Some(uri) = raw_of(plan, raws, Buffer::HttpUri)
                && normalised(uri)
            {
                return Err(Unsatisfied::Uncarried("http.uri"));
            }
            let (request, response) = exchange(plan, raws)?;
            let mut connection = opened(endpoints, &mut stream, shape.handshake);
            if let Some(partner) = partner {
                let (request, response) = exchange(&partner.plan, &partner.raws)?;
                connection.send(Side::Client, &request);
                connection.send(Side::Server, &response);
            }
            connection.send(Side::Client, &request);
            connection.send(Side::Server, &response);
            connection.close();
            Ok(connection.into_capture())
        }
        Carrier::Dns => dns_flow(plan, raws, shape, &endpoints, &mut stream),
        Carrier::Tls => {
            let (hello, answer) = handshake(plan, raws, seed)?;
            let mut connection = opened(endpoints, &mut stream, shape.handshake);
            connection.send(Side::Client, &hello);
            connection.send(Side::Server, &answer);
            connection.close();
            Ok(connection.into_capture())
        }
    }
}

/// The DNS flow of `plan` carrying `raws`, of `shape`: established first
/// where the rule asks it -- once both ends sent, a question and its
/// answer of a name the rule's own does not hold in --, the partner's
/// question, then the rule's.
fn dns_flow(
    plan: &Plan,
    raws: &[Vec<u8>],
    shape: &Shape,
    endpoints: &Endpoints,
    stream: &mut Seeded,
) -> Result<Capture, Unsatisfied> {
    let mut capture = Capture::new();
    let mut names = Vec::new();
    if plan.established && shape.handshake {
        names.push(warm_name(plan)?);
    }
    if let Some(partner) = plan.partner.as_deref() {
        let theirs = raw_of(&partner.plan, &partner.raws, Buffer::DnsQuery);
        names.push(theirs.unwrap_or(b"example.org").to_vec());
    }
    let ours = raw_of(plan, raws, Buffer::DnsQuery).unwrap_or(b"example.org");
    names.push(ours.to_vec());
    for name in &names {
        let id = u16::try_from(stream.up_to(u64::from(u16::MAX))).unwrap_or(0);
        let query = dns::query(id, name, 1).map_err(|_| Unsatisfied::Uncarried("dns.query"))?;
        let answer = dns::answer(id, name, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53)))
            .map_err(|_| Unsatisfied::Uncarried("dns.query"))?;
        udp::send(&mut capture, endpoints, Side::Client, &query);
        udp::send(&mut capture, endpoints, Side::Server, &answer);
    }
    Ok(capture)
}

/// Whether a server's normalising of a request's target may change `uri`:
/// a percent sign, a backslash, a dot segment, two slashes in a row, or a
/// byte not printable (RFC 3986 sections 2.1 and 5.2.4).
fn normalised(uri: &[u8]) -> bool {
    uri.iter()
        .any(|byte| matches!(byte, b'%' | b'\\') || !byte.is_ascii_graphic())
        || contains(uri, b"//")
        || contains(uri, b"/./")
        || contains(uri, b"/../")
        || uri.ends_with(b"/.")
        || uri.ends_with(b"/..")
}

/// A name to ask first, so that the flow is established, that the plan's
/// `dns.query` does not hold in.
fn warm_name(plan: &Plan) -> Result<Vec<u8>, Unsatisfied> {
    let query = plan
        .inspections
        .iter()
        .find(|inspection| inspection.buffer == Buffer::DnsQuery);
    [&b"warm.example"[..], b"first.example", b"a.b.example"]
        .into_iter()
        .find(|name| {
            query.is_none_or(|inspection| {
                meaning::holds(&inspection.transforms, &inspection.matches, name) == Ok(false)
            })
        })
        .map(<[u8]>::to_vec)
        .ok_or(Unsatisfied::Keyword("flow:established over DNS"))
}

/// A connection of `endpoints` opened by its handshake, or (`handshake`
/// false) taken up with no handshake written: each side's first segment
/// its data's.
fn opened(endpoints: Endpoints, stream: &mut Seeded, handshake: bool) -> Connection {
    if handshake {
        return Connection::open(endpoints, stream);
    }
    let mut connection = Connection::new(endpoints, stream);
    for side in [Side::Client, Side::Server] {
        let next = connection.initial(side).wrapping_add(1);
        connection.set_next(side, next);
    }
    // A bare acknowledgement, as a flow seen from its middle begins.
    let (sequence, acknowledgement) =
        (connection.next(Side::Client), connection.next(Side::Server));
    connection.write(&Segment {
        from: Side::Client,
        sequence,
        acknowledgement: Some(acknowledgement),
        flags: 0,
        window: WINDOW,
        urgent: 0,
        options: &[],
        data: &[],
        checksum: Checksum::Sealed,
    });
    connection
}

/// The request and the answer carrying the plan's HTTP buffers.
fn exchange(plan: &Plan, raws: &[Vec<u8>]) -> Result<(Vec<u8>, Vec<u8>), Unsatisfied> {
    let text = |buffer: Buffer, default: &'static str| -> Result<String, Unsatisfied> {
        raw_of(plan, raws, buffer).map_or(Ok(default.to_owned()), |raw| {
            String::from_utf8(raw.to_vec()).map_err(|_| Unsatisfied::Uncarried(buffer.word()))
        })
    };
    let method = text(Buffer::HttpMethod, "GET")?;
    let uri = match raw_of(plan, raws, Buffer::HttpUriRaw) {
        Some(_) => text(Buffer::HttpUriRaw, "/")?,
        None => text(Buffer::HttpUri, "/index.html")?,
    };
    let status = text(Buffer::HttpStatCode, "200")?;
    let status: u16 = status
        .parse()
        .ok()
        .filter(|status| (100..=599).contains(status))
        .ok_or(Unsatisfied::Uncarried("http.stat_code"))?;
    let to_server = plan.sender == Side::Client;
    let mut request = http::Request::new(&method, &uri);
    let mut response = http::Response::new(status);
    let host = raw_of(plan, raws, Buffer::HttpHost)
        .or_else(|| raw_of(plan, raws, Buffer::HttpHostRaw))
        .unwrap_or(b"www.example.com");
    request = request.with("Host", host);
    for (inspection, raw) in plan.inspections.iter().zip(raws) {
        let Some(name) = field(inspection.buffer) else {
            continue;
        };
        if matches!(inspection.buffer, Buffer::HttpHost | Buffer::HttpHostRaw) {
            continue;
        }
        let in_request = match inspection.buffer.side() {
            BufferSide::Request => true,
            BufferSide::Response => false,
            BufferSide::Either => to_server,
        };
        if in_request {
            request = request.with(name, raw);
        } else {
            response = response.with(name, raw);
        }
    }
    if let Some(cookie) = raw_of(plan, raws, Buffer::HttpCookie) {
        if to_server {
            request = request.with("Cookie", cookie);
        } else {
            response = response.with("Set-Cookie", cookie);
        }
    }
    if let Some(body) = raw_of(plan, raws, Buffer::HttpRequestBody) {
        request.body = body.to_vec();
    }
    match raw_of(plan, raws, Buffer::FileData) {
        Some(data) if to_server => request.body = data.to_vec(),
        Some(data) => response.body = data.to_vec(),
        None => response.body = b"atomos".to_vec(),
    }
    let request = http::request(&request).map_err(|_| Unsatisfied::Uncarried("http request"))?;
    let response =
        http::response(&response).map_err(|_| Unsatisfied::Uncarried("http response"))?;
    Ok((request, response))
}

/// The client's hello and the server's answer up to its hello's end,
/// carrying the plan's TLS buffers.
fn handshake(plan: &Plan, raws: &[Vec<u8>], seed: u64) -> Result<(Vec<u8>, Vec<u8>), Unsatisfied> {
    let mut stream = Seeded::new(seed);
    let mut random = [0u8; 32];
    for chunk in random.chunks_mut(8) {
        chunk.copy_from_slice(&stream.draw().to_be_bytes());
    }
    let name = raw_of(plan, raws, Buffer::TlsSni).unwrap_or(b"www.example.com");
    let mut hello = tls::ClientHello::new(random, Some(name));
    // TLS 1.2, whose certificates are sent in the clear.
    hello.versions = Vec::new();
    let subject = raw_of(plan, raws, Buffer::TlsCertSubject);
    let issuer = raw_of(plan, raws, Buffer::TlsCertIssuer);
    let distinguished = match (subject, issuer) {
        (Some(subject), Some(issuer)) if subject != issuer => {
            return Err(Unsatisfied::Keyword(
                "a subject and an issuer of a certificate apart",
            ));
        }
        (Some(one), _) | (None, Some(one)) => one,
        (None, None) => b"CN=www.example.com",
    };
    let common = distinguished
        .strip_prefix(b"CN=")
        .and_then(|common| std::str::from_utf8(common).ok())
        .ok_or(Unsatisfied::Uncarried("tls.cert_subject"))?;
    let mut key = [0u8; 32];
    for chunk in key.chunks_mut(8) {
        chunk.copy_from_slice(&stream.draw().to_be_bytes());
    }
    let certificate =
        tls::certificate(common, key).map_err(|_| Unsatisfied::Uncarried("tls.cert_subject"))?;
    let mut server_random = [0u8; 32];
    for chunk in server_random.chunks_mut(8) {
        chunk.copy_from_slice(&stream.draw().to_be_bytes());
    }
    let server = tls::ServerHello {
        random: server_random,
        cipher: 0xc02f,
        session: Vec::new(),
    };
    let mut answer = server.handshake();
    answer.extend(tls::certificates(&[certificate]));
    answer.extend(tls::server_hello_done());
    Ok((
        tls::records(tls::HANDSHAKE, tls::TLS_1_0, &hello.handshake(), &[]),
        tls::records(tls::HANDSHAKE, tls::TLS_1_2, &answer, &[]),
    ))
}

#[cfg(test)]
mod tests;
