// SPDX-License-Identifier: Apache-2.0

//! The own intrusion detection engine's application layer (roadmap
//! M5.258): what a flow's bytes are, read as an observer reads them --
//! never refused, every ambiguity said -- and the buffers the carried
//! rules inspect, made from one reading.
//!
//! - [`detect`]: a flow's protocol found by its first bytes, on any port.
//! - [`http`]: HTTP/1 through `atomos-http`'s observer, its bodies'
//!   content codings decoded within a bound.
//! - [`dns`]: DNS through `atomos-dns`, over UDP and TCP.
//! - [`tls`]: TLS's records and handshake, the two hellos and TLS 1.2's
//!   certificates, read by OpenSSL through `atomos-cryptography`.
//! - [`fingerprint`]: JA3's and JA3S's strings and JA4's fingerprint.
//! - [`buffer`]: the buffers, by the keywords that name them.
//! - [`event`]: what was seen that a reader would not agree on.
//!
//! An [`Application`] is one flow's: the engine hands it each direction's
//! bytes in order -- a stream's as its reassembly hands them, a datagram
//! whole -- and reads the buffers and events of what they made whole.
//! Every flow's memory and work are drawn from its [`Budget`], the one
//! the engine gives it: a flow that would take more is read no further
//! and says so ([`Event::Exhausted`]). Nothing here reads a socket, keeps
//! a clock or starts a thread.
//!
//! ```
//! use atomos_budget::{Budget, Limits};
//! use atomos_intrusion_protocols::buffer::Buffer;
//! use atomos_intrusion_protocols::detect::{Protocol, Transport};
//! use atomos_intrusion_protocols::{Application, Bounds, Direction, Output};
//!
//! // A flow on any port, its client's request split in two segments.
//! let budget = Budget::new(Limits { bytes: 1 << 20, work: 1 << 20 });
//! let mut flow = Application::new(Transport::Stream, budget, Bounds::STANDARD);
//! let mut out = Output::default();
//! flow.read(Direction::ToServer, b"GET /a/%2e%2e/b HTTP/1.1\r\nHo", &mut out);
//! flow.read(Direction::ToServer, b"st: example.test\r\n\r\n", &mut out);
//! assert_eq!(flow.protocol(), Some(Protocol::Http));
//! let uri = out.buffers.iter().find(|seen| seen.buffer == Buffer::HttpUri);
//! assert_eq!(uri.map(|seen| seen.bytes.as_slice()), Some(&b"/b"[..]));
//! assert!(out.events.is_empty());
//! ```
//!
//! OpenSSL reads a server's certificates in the process that calls
//! [`Application::read`]: the engine (roadmap M5.259) calls it only from
//! inside its confined reading process, never unconfined, so that a
//! hostile certificate meets no more than that process may touch.

#![forbid(unsafe_code)]

pub mod buffer;
pub mod detect;
pub mod dns;
pub mod event;
pub mod fingerprint;
pub mod http;
pub mod tls;

use atomos_budget::{Budget, Reservation};
use atomos_http::observer::Personality;

use buffer::{Buffer, Inspected};
use detect::{Probed, Protocol, Transport};
use event::{Event, Noted};

/// The capacity a buffer of `capacity` grows to for `wanted` bytes: at
/// least twice what it had, so that bytes that come a few at a time are
/// moved a bounded number of times in all, never once for each piece.
pub(crate) fn grown(capacity: usize, wanted: usize) -> usize {
    if wanted <= capacity {
        capacity
    } else {
        wanted.max(capacity.saturating_mul(2))
    }
}

/// `bytes` appended to `buffer`, whose capacity grows to [`grown`]'s: what
/// a reservation made by [`grown`] before covers.
pub(crate) fn append(buffer: &mut Vec<u8>, bytes: &[u8]) {
    let wanted = buffer.len() + bytes.len();
    buffer.reserve_exact(grown(buffer.capacity(), wanted) - buffer.len());
    buffer.extend_from_slice(bytes);
}

/// Which way bytes go.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// From the client, who opened the flow, to the server.
    ToServer,
    /// From the server to the client.
    ToClient,
}

/// Memory a reader holds, reserved of its flow's budget as it grows and
/// given back as it shrinks.
#[derive(Debug)]
pub(crate) struct Holding {
    reservation: Reservation,
}

impl Holding {
    /// Nothing held yet, of `budget`: each reader of a flow holds its
    /// buffers through one.
    pub(crate) fn new(budget: &Budget) -> Self {
        Self {
            reservation: budget.nothing(),
        }
    }

    /// The reservation made `bytes`: false where the budget has no more,
    /// what was held before kept.
    pub(crate) fn to(&mut self, bytes: usize) -> bool {
        let bytes = bytes as u64;
        let held = self.reservation.bytes();
        if bytes > held {
            return self.reservation.grow(bytes - held).is_ok();
        }
        self.reservation.shrink_to(bytes);
        true
    }

    /// The reservation made no more than `bytes`: what a reader holds after
    /// it read, which is never more than it reserved before.
    pub(crate) fn settle(&mut self, bytes: usize) {
        self.reservation
            .shrink_to(self.reservation.bytes().min(bytes as u64));
    }

    /// Everything given back.
    pub(crate) fn release(&mut self) {
        self.reservation.shrink_to(0);
    }
}

/// What a flow's application layer may hold and read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// The most bytes of a direction held while its protocol is probed;
    /// a flow not found within them is unknown.
    pub probe: usize,
    /// What an HTTP observer holds.
    pub http: atomos_http::observer::Bounds,
    /// What an HTTP body's content coding may decode to, and the memory
    /// its decoder may take.
    pub decoded: atomos_archive_decoder::Bounds,
    /// What a TLS observer holds.
    pub tls: tls::Bounds,
}

impl Bounds {
    /// 4 KiB to probe a flow by; HTTP's, TLS's standard bounds; a body
    /// decoded to as many bytes as HTTP keeps of it, its decoder within
    /// 256 KiB.
    pub const STANDARD: Self = Self {
        probe: 4 << 10,
        http: atomos_http::observer::Bounds::STANDARD,
        decoded: atomos_archive_decoder::Bounds {
            expanded_bytes: atomos_http::observer::Bounds::STANDARD.content as u64,
            memory_bytes: 256 << 10,
        },
        tls: tls::Bounds::STANDARD,
    };
}

/// What a flow's bytes made the application layer see.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Output {
    /// The buffers made whole, in order.
    pub buffers: Vec<Inspected>,
    /// What was seen that a reader would not agree on, in order, each with
    /// its transaction and direction.
    pub events: Vec<Noted>,
    /// Every DNS message read, in order: what the responder names
    /// destinations by.
    pub dns: Vec<dns::Seen>,
}

impl Output {
    /// `events`, seen in `transaction` of `direction`, appended.
    pub(crate) fn note(
        &mut self,
        transaction: u64,
        direction: Direction,
        events: impl IntoIterator<Item = Event>,
    ) {
        self.events.extend(events.into_iter().map(|event| Noted {
            transaction,
            direction,
            event,
        }));
    }
}

/// Where a flow's reading stands.
#[derive(Debug)]
enum Reading {
    /// Its first bytes are held while its protocol is probed; whether the
    /// client's are a request line begun and not yet ended, as the last
    /// probe found.
    Probing {
        to_server: Vec<u8>,
        to_client: Vec<u8>,
        pending: bool,
    },
    Http(http::Flow),
    Tls(TlsFlow),
    DnsStream(dns::Stream, u64),
    DnsDatagrams(u64),
    /// Not a protocol this crate reads.
    Unknown,
}

/// A TLS flow and how much of what it said is handed on.
#[derive(Debug)]
struct TlsFlow {
    observer: tls::Observer,
    client_hello: bool,
    server_hello: bool,
    certificates: usize,
}

/// One flow's application layer.
#[derive(Debug)]
pub struct Application {
    transport: Transport,
    personality: Personality,
    budget: Budget,
    bounds: Bounds,
    holding: Holding,
    reading: Reading,
    /// The direction whose first bytes are yet to be probed against the
    /// protocol the other direction's were found to be.
    unverified: Option<Direction>,
}

impl Application {
    /// The application layer of a flow carried over `transport`, its memory
    /// and work drawn from `budget` within `bounds`, an HTTP target read as
    /// RFC 3986 reads it.
    #[must_use]
    pub fn new(transport: Transport, budget: Budget, bounds: Bounds) -> Self {
        Self::with(transport, budget, bounds, Personality::Rfc)
    }

    /// The application layer of a flow to a server the engine knows to be
    /// `personality`'s: its HTTP targets read as that server reads them.
    #[must_use]
    pub fn with(
        transport: Transport,
        budget: Budget,
        bounds: Bounds,
        personality: Personality,
    ) -> Self {
        Self {
            transport,
            personality,
            holding: Holding::new(&budget),
            budget,
            bounds,
            reading: Reading::Probing {
                to_server: Vec::new(),
                to_client: Vec::new(),
                pending: false,
            },
            unverified: None,
        }
    }

    /// The flow's protocol, once found.
    #[must_use]
    pub fn protocol(&self) -> Option<Protocol> {
        match self.reading {
            Reading::Http(_) => Some(Protocol::Http),
            Reading::Tls(_) => Some(Protocol::Tls),
            Reading::DnsStream(..) | Reading::DnsDatagrams(_) => Some(Protocol::Dns),
            Reading::Probing { .. } | Reading::Unknown => None,
        }
    }

    /// Whether its protocol is known to be none this crate reads.
    #[must_use]
    pub fn unknown(&self) -> bool {
        matches!(self.reading, Reading::Unknown)
    }

    /// The next bytes of `direction` -- of a stream, in order; of
    /// datagrams, one whole -- and what they made it see, into `out`.
    pub fn read(&mut self, direction: Direction, bytes: &[u8], out: &mut Output) {
        if self.unverified == Some(direction) && !bytes.is_empty() {
            // The other direction's first bytes, probed as far as a probe
            // reads: work, as every probe's bytes are.
            self.unverified = None;
            let probed = &bytes[..bytes.len().min(self.bounds.probe)];
            if self.budget.spend(probed.len() as u64).is_err() {
                self.exhausted(direction, out);
                return;
            }
            if let (Probed::Found(said), Some(found)) = (
                detect::probe(self.transport, direction, probed),
                self.protocol(),
            ) && said != found
            {
                out.note(0, direction, [Event::ProtocolsDisagree]);
            }
        }
        match &mut self.reading {
            Reading::Probing {
                to_server,
                to_client,
                pending,
            } => {
                let held = (std::mem::take(to_server), std::mem::take(to_client));
                let pending = *pending;
                self.probe(direction, bytes, held, pending, out);
            }
            Reading::Http(flow) => flow.read(direction, bytes, out),
            Reading::Tls(flow) => {
                let mut events = Vec::new();
                flow.observer.read(direction, bytes, &mut events);
                out.note(0, direction, events);
                flow.hand_on(out);
            }
            Reading::DnsStream(stream, next) => {
                // What a segment made seen is the transaction of the first
                // message it ends, or of the one it begins.
                let mut events = Vec::new();
                let seen = stream.read(direction, bytes, &mut events);
                out.note(*next, direction, events);
                for message in seen {
                    dns_seen(message, direction, next, out);
                }
            }
            Reading::DnsDatagrams(next) => {
                if self.budget.spend(bytes.len() as u64).is_err() {
                    out.note(*next, direction, [Event::Exhausted]);
                    self.reading = Reading::Unknown;
                    return;
                }
                let mut events = Vec::new();
                let message = dns::read(bytes, &mut events);
                out.note(*next, direction, events);
                if let Some(message) = message {
                    dns_seen(message, direction, next, out);
                }
            }
            Reading::Unknown => {}
        }
    }

    /// The flow's `direction` ended: what was read to its end said.
    pub fn close(&mut self, direction: Direction, out: &mut Output) {
        if let Reading::Http(flow) = &mut self.reading {
            flow.close(direction, out);
        }
    }

    /// `bytes` of `direction` probed, with what the flow held before of
    /// each direction and whether the client's were a request line begun:
    /// held again while the protocol is not yet found. Every probe's bytes
    /// are work: a probe reads what its direction holds again with each
    /// piece, so that pieces of a byte cost their square, and the budget
    /// ends that.
    fn probe(
        &mut self,
        direction: Direction,
        bytes: &[u8],
        (mut to_server, mut to_client): (Vec<u8>, Vec<u8>),
        was_pending: bool,
        out: &mut Output,
    ) {
        let (held, other) = match direction {
            Direction::ToServer => (&mut to_server, &mut to_client),
            Direction::ToClient => (&mut to_client, &mut to_server),
        };
        let datagram = self.transport == Transport::Datagram;
        // A client's request line not yet ended is held past the probe's
        // bound, up to a line's and its end: a method the probe does not
        // know proves HTTP only by its line's version, and padding must not
        // make it unknown. Past that the client waits, its bytes not held,
        // for the server's first bytes to decide.
        let line = self
            .bounds
            .probe
            .max(self.bounds.http.line.saturating_add(2));
        if !datagram && direction == Direction::ToServer && held.len() >= line {
            self.reading = Reading::Probing {
                to_server,
                to_client,
                pending: was_pending,
            };
            return;
        }
        let mut kept = 0;
        // A request line found pending is held to the line's bound at once.
        let mut bound = if was_pending && direction == Direction::ToServer {
            line
        } else {
            self.bounds.probe
        };
        let (probed, pending) = loop {
            let probed = if datagram {
                kept = bytes.len();
                if self.budget.spend(bytes.len() as u64).is_err() {
                    self.exhausted(direction, out);
                    return;
                }
                detect::probed(self.transport, direction, bytes)
            } else {
                // Of a stream no more is held than a probe reads: what
                // passes its bound is read once the protocol is found,
                // after what was held. The bytes are reserved before they
                // are held.
                let more = (bytes.len() - kept).min(bound.saturating_sub(held.len()));
                if !self
                    .holding
                    .to(grown(held.capacity(), held.len() + more) + other.capacity())
                    || self.budget.spend((held.len() + more) as u64).is_err()
                {
                    self.exhausted(direction, out);
                    return;
                }
                append(held, &bytes[kept..kept + more]);
                kept += more;
                detect::probed(self.transport, direction, held)
            };
            if probed.1 && bound < line && kept < bytes.len() {
                bound = line;
                continue;
            }
            break probed;
        };
        // A server may speak first: its direction alone decides nothing
        // while the client's may still come -- within the probe's bound. A
        // client's request line not yet ended waits for the server at its
        // own.
        let wait = !datagram
            && (pending
                || kept == bytes.len()
                    && held.len() <= self.bounds.probe
                    && (probed == Probed::More || direction == Direction::ToClient));
        let found = match probed {
            Probed::Found(protocol) => protocol,
            Probed::More | Probed::Unknown if wait => {
                self.reading = Reading::Probing {
                    to_server,
                    to_client,
                    pending: if direction == Direction::ToServer {
                        pending
                    } else {
                        was_pending
                    },
                };
                return;
            }
            Probed::More | Probed::Unknown => {
                self.unknown_now();
                return;
            }
        };
        self.reading = self.reader(found);
        if datagram {
            self.read(direction, bytes, out);
        } else {
            self.unverified = Some(match direction {
                Direction::ToServer => Direction::ToClient,
                Direction::ToClient => Direction::ToServer,
            });
            let rest = &bytes[kept..];
            for (side, held) in [
                (Direction::ToServer, to_server),
                (Direction::ToClient, to_client),
            ] {
                if !held.is_empty() {
                    self.read(side, &held, out);
                }
                if side == direction && !rest.is_empty() {
                    self.read(side, rest, out);
                }
            }
        }
        // The probe's bytes are given back only once they are read and let
        // go: while the reader reads them, both hold them.
        self.holding.release();
    }

    /// The reading of a flow found to be `protocol`.
    fn reader(&self, protocol: Protocol) -> Reading {
        let budget = self.budget.clone();
        match (protocol, self.transport) {
            (Protocol::Http, _) => {
                Reading::Http(http::Flow::with(budget, self.bounds, self.personality))
            }
            (Protocol::Tls, _) => Reading::Tls(TlsFlow {
                observer: tls::Observer::new(budget, self.bounds.tls),
                client_hello: false,
                server_hello: false,
                certificates: 0,
            }),
            (Protocol::Dns, Transport::Stream) => Reading::DnsStream(dns::Stream::new(budget), 0),
            (Protocol::Dns, Transport::Datagram) => Reading::DnsDatagrams(0),
        }
    }

    /// The budget had no more while `direction` was probed: said, and the
    /// flow read no further.
    fn exhausted(&mut self, direction: Direction, out: &mut Output) {
        out.note(0, direction, [Event::Exhausted]);
        self.unknown_now();
    }

    fn unknown_now(&mut self) {
        self.holding.release();
        self.reading = Reading::Unknown;
    }
}

/// A DNS message read, handed on: its questions' names as `dns.query`
/// where it asks, and the message itself.
fn dns_seen(message: dns::Seen, direction: Direction, next: &mut u64, out: &mut Output) {
    let transaction = *next;
    *next += 1;
    if !message.response {
        for (name, _) in &message.questions {
            out.buffers.push(Inspected {
                transaction,
                direction,
                buffer: Buffer::DnsQuery,
                bytes: name.clone(),
            });
        }
    }
    out.dns.push(message);
}

impl TlsFlow {
    /// What the handshake said since it was last asked, as buffers.
    fn hand_on(&mut self, out: &mut Output) {
        let said = self.observer.said();
        let mut push = |direction, buffer, bytes: Vec<u8>| {
            out.buffers.push(Inspected {
                transaction: 0,
                direction,
                buffer,
                bytes,
            });
        };
        if !self.client_hello
            && let Some(hello) = &said.client_hello
        {
            self.client_hello = true;
            if let Some(name) = hello.server_name() {
                push(Direction::ToServer, Buffer::TlsSni, name.to_vec());
            }
            for protocol in hello.protocols() {
                push(Direction::ToServer, Buffer::TlsAlpn, protocol.to_vec());
            }
            push(
                Direction::ToServer,
                Buffer::Ja3String,
                fingerprint::ja3(hello).into_bytes(),
            );
            push(
                Direction::ToServer,
                Buffer::Ja4Hash,
                fingerprint::ja4(hello, fingerprint::Carrier::Tcp).into_bytes(),
            );
        }
        if !self.server_hello
            && let Some(hello) = &said.server_hello
        {
            self.server_hello = true;
            push(
                Direction::ToClient,
                Buffer::Ja3sString,
                fingerprint::ja3s(hello).into_bytes(),
            );
        }
        for (at, certificate) in said.certificates.iter().enumerate().skip(self.certificates) {
            if at == 0 {
                push(
                    Direction::ToClient,
                    Buffer::TlsCertSubject,
                    certificate.subject.clone().into_bytes(),
                );
                push(
                    Direction::ToClient,
                    Buffer::TlsCertIssuer,
                    certificate.issuer.clone().into_bytes(),
                );
                push(
                    Direction::ToClient,
                    Buffer::TlsCertSerial,
                    certificate.serial.clone().into_bytes(),
                );
            }
            push(
                Direction::ToClient,
                Buffer::TlsCerts,
                certificate.der.clone(),
            );
        }
        self.certificates = said.certificates.len();
    }
}

#[cfg(test)]
mod tests;
