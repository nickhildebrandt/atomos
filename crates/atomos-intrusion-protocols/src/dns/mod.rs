// SPDX-License-Identifier: Apache-2.0

//! DNS as an observer reads it, through DNS's one reader of its wire
//! format (decision 0271): a datagram of UDP is one message; a stream of
//! TCP carries messages after their two octets of length, split however
//! its segments fall (RFC 1035 section 4.2.2, `atomos_dns::tcp::split`).
//!
//! A message that does not read whole is read as far as it holds whole
//! questions and records (`atomos_dns::message::read_prefix`), and said; a
//! message that reads not even so is said and left. What a rule inspects
//! of it is each question's name (`dns.query`); what the responder names
//! destinations by is each answer.

use std::net::IpAddr;

use atomos_budget::Budget;
use atomos_dns::message::{self, Data, Message};
use atomos_dns::name::Name;

use crate::event::Event;
use crate::{Direction, Holding, append, grown};

/// The bit of a header's flags RFC 1035 section 4.1.1 reserves (`Z`).
const RESERVED: u16 = 0x0040;

/// What an answer says of its name, as far as a rule or the responder
/// reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Said {
    /// An address of the name (`A`, `AAAA`).
    Address(IpAddr),
    /// The canonical name it stands for (`CNAME`).
    Alias(Vec<u8>),
    /// A record of another type, by its type.
    Other(u16),
}

/// One answer of a response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The name it answers for, as text.
    pub name: Vec<u8>,
    /// How many seconds it may be kept.
    pub ttl: u32,
    /// What it says.
    pub said: Said,
}

/// One message, as a rule reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    /// Its identifier.
    pub id: u16,
    /// Whether it is a response.
    pub response: bool,
    /// Its operation.
    pub opcode: u8,
    /// Its response code.
    pub rcode: u8,
    /// Each question's name as text (`dns.query`) and type, in order.
    pub questions: Vec<(Vec<u8>, u16)>,
    /// Its answers, in order.
    pub answers: Vec<Answer>,
}

/// A name's text as a rule reads it: its labels' bytes as they came,
/// apart by dots, without a final one; the root empty.
#[must_use]
pub fn text(name: &Name) -> Vec<u8> {
    let mut text = Vec::with_capacity(name.wire_length());
    for (at, label) in name.labels().enumerate() {
        if at > 0 {
            text.push(b'.');
        }
        text.extend_from_slice(label);
    }
    text
}

/// What a rule reads of `message`.
fn seen(message: &Message) -> Seen {
    Seen {
        id: message.id,
        response: message.flags.has(message::Flag::Response),
        opcode: message.flags.opcode(),
        rcode: message.flags.rcode(),
        questions: message
            .questions
            .iter()
            .map(|question| (text(&question.name), question.kind))
            .collect(),
        answers: message
            .answers
            .iter()
            .map(|record| Answer {
                name: text(&record.name),
                ttl: record.ttl,
                said: match &record.data {
                    Data::Address4(address) => Said::Address(IpAddr::V4(*address)),
                    Data::Address6(address) => Said::Address(IpAddr::V6(*address)),
                    Data::CanonicalName(name) => Said::Alias(text(name)),
                    other => Said::Other(other.kind()),
                },
            })
            .collect(),
    }
}

/// The message `bytes` hold, as a rule reads it, its faults said into
/// `events`; none where it reads not even in part.
#[must_use]
pub fn read(bytes: &[u8], events: &mut Vec<Event>) -> Option<Seen> {
    let message = if let Ok(message) = message::read(bytes) {
        message
    } else {
        events.push(Event::DnsMalformed);
        message::read_prefix(bytes).ok()?.message
    };
    if message.flags.bits() & RESERVED != 0 {
        events.push(Event::DnsReservedBit);
    }
    Some(seen(&message))
}

/// One direction of a stream of DNS over TCP.
#[derive(Debug)]
struct Side {
    held: Vec<u8>,
    holding: Holding,
    ended: bool,
}

/// A flow of DNS over TCP, as an observer of both its directions reads it.
#[derive(Debug)]
pub struct Stream {
    budget: Budget,
    client: Side,
    server: Side,
}

impl Stream {
    /// An observer of one flow whose memory and work `budget` bounds.
    #[must_use]
    pub fn new(budget: Budget) -> Self {
        Self {
            client: Side {
                held: Vec::new(),
                holding: Holding::new(&budget),
                ended: false,
            },
            server: Side {
                held: Vec::new(),
                holding: Holding::new(&budget),
                ended: false,
            },
            budget,
        }
    }

    /// The next bytes of `direction`, in order: every message they make
    /// whole, its faults and the flow's said into `events`.
    pub fn read(
        &mut self,
        direction: Direction,
        bytes: &[u8],
        events: &mut Vec<Event>,
    ) -> Vec<Seen> {
        let side = match direction {
            Direction::ToServer => &mut self.client,
            Direction::ToClient => &mut self.server,
        };
        if side.ended {
            return Vec::new();
        }
        // The bytes are reserved before they are held.
        let wanted = grown(side.held.capacity(), side.held.len() + bytes.len());
        if self.budget.spend(bytes.len() as u64).is_err() || !side.holding.to(wanted) {
            events.push(Event::Exhausted);
            side.ended = true;
            side.held = Vec::new();
            side.holding.release();
            return Vec::new();
        }
        append(&mut side.held, bytes);
        let mut seen = Vec::new();
        let mut rest: &[u8] = &side.held;
        while let Some((message, after)) = atomos_dns::tcp::split(rest) {
            seen.extend(read(message, events));
            rest = after;
        }
        let used = side.held.len() - rest.len();
        side.held.drain(..used);
        if side.held.len() < side.held.capacity() / 4 {
            side.held.shrink_to_fit();
        }
        // Never more than was reserved before: the reservation shrinks.
        side.holding.settle(side.held.capacity());
        seen
    }
}

#[cfg(test)]
mod tests;
