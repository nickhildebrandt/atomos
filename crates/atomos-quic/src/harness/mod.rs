// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The fuzz targets' way to a connection behind its handshake (CONTRIBUTING
//! §7, "A protocol a server keeps state for is driven, not only read" and
//! "A reader behind an outer layer is fuzzed past it"): the two ends of the
//! link's transport ([`link::Transport`], on its profile) in one process, on
//! a clock of their own, connected by a whole handshake -- the Retry
//! included -- and a packet of any frames protected under the 1-RTT keys of
//! one end and handed to the other through its transport, as a peer holding
//! the keys sends it. So a fuzzer's frames reach the connection's state --
//! its streams, flow control, acknowledgements and connection IDs -- and not
//! only the packet protection, which no mutation passes. The keys stay
//! inside the crate: what leaves is the protected packet.
//!
//! The draws of the two endpoints and their connections that need not be
//! unpredictable -- when a key update begins, whether the spin bit spins --
//! are made from the seed the pair is made with, so that a run is the same
//! run in every process. The handshake's own randomness, the key
//! exchange's and the connection IDs' keys, is the machine's, and changes
//! nothing a frame reaches; so is the packet number each connection skips
//! to catch a forged acknowledgement (RFC 9000 section 21.4), which a peer
//! must not predict: an acknowledgement of a range of the first packets
//! names it in some runs and not in others, and closes the connection with
//! `PROTOCOL_VIOLATION` in those. An input that carries such an
//! acknowledgement may replay otherwise than it ran.
//!
//! Compiled for the crate's tests and behind the feature `harness`, which
//! the crate's manifest names `fuzzing-only` and no build of the main
//! workspace turns on (C-CRYPTO-3, the `deps` stage's).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroUsize};
use std::sync::Arc;

use atomos_cryptography::quic::{ContactKey, Link};
use atomos_secret::SecretBox;
use bytes::BytesMut;

use crate::crypto::Cryptography;
use crate::link::{self, Received, Transport};
use crate::packet::SpaceId;
use crate::prefilter::{Budgets, Rate};
use crate::{
    Connection, ConnectionHandle, Dir, Duration, Event, Instant, Lost, StreamId,
    TransportErrorCode, Unstarted,
};

/// The contact key of the project both ends belong to.
const CONTACT_KEY: [u8; 32] = [7; 32];

/// The most rounds of sending and taking in that one step of the pair
/// runs, so that two ends that answered each other without end would
/// still end it: a step that reaches it has moved more datagrams than any
/// exchange of the link needs.
const ROUNDS: usize = 64;

/// One of the link's two ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The end that answers: its connection is the server's.
    Answering,
    /// The end that starts the link: its connection is the client's.
    Starting,
}

impl Role {
    /// The index of its end in [`Linked`].
    fn index(self) -> usize {
        match self {
            Self::Answering => 0,
            Self::Starting => 1,
        }
    }

    /// The other end.
    fn other(self) -> Self {
        match self {
            Self::Answering => Self::Starting,
            Self::Starting => Self::Answering,
        }
    }
}

atomos_error::error! {
    /// Why a linked pair could not be made.
    #[derive(Debug)]
    pub enum Unlinked {
        /// OpenSSL refused the link's profile or a derivation of its keys.
        #[error("the link's keys could not be made")]
        Keyed(#[source] atomos_cryptography::Refused),
        /// An end's transport could not be made.
        #[error("an end's transport could not be made")]
        Transported(#[source] link::Error),
        /// The starting end's connection could not be started.
        #[error("the starting end's connection could not be started")]
        Unstarted(#[source] Unstarted),
        /// The handshake did not complete at both ends.
        #[error("the handshake did not complete at both ends")]
        Unconnected,
    }
}

/// What an end holds of what its peer sent, against the most its
/// configuration lets it hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Held {
    /// The bytes the assemblers of its streams' receiving halves and of the
    /// CRYPTO data of each of its three spaces hold.
    pub bytes: usize,
    /// The most they may hold: each half's bound for the stream window,
    /// and each space's CRYPTO data's for the cryptographic buffer
    /// (decision 0382 item 7), summed -- an assembler that holds nothing
    /// adds its whole bound.
    pub bytes_bound: usize,
    /// The assemblers that hold more than their own bound: each is held to
    /// its own, not only the sum to the sum, so that an empty space's or
    /// half's bound leaves no room to another.
    pub over: usize,
    /// The receiving halves it keeps.
    pub halves: usize,
    /// The most halves it may keep: one for each stream the peer may have
    /// open at once and each bidirectional stream it opened itself.
    pub halves_bound: usize,
    /// The sequence numbers of its peer's connection IDs queued to retire
    /// once the last packet handed to it was taken in, before the ends run
    /// on.
    pub retirements: usize,
    /// The most that may be queued then: the queue's bound
    /// (RUSTSEC-2026-0339), with the IDs a server retires at once when it
    /// first leaves the client's first -- at most a queue's length of them
    /// -- and the retirements its acknowledgements found lost while the
    /// packet was taken in and put back in the queue: the queue's bound does
    /// not count retirements in flight, as congestion control bounds them.
    /// Those acknowledged leave the queue's room as it was.
    pub retirements_bound: usize,
}

impl Held {
    /// Whether it holds within every bound.
    #[must_use]
    pub fn within(&self) -> bool {
        self.bytes <= self.bytes_bound
            && self.over == 0
            && self.halves <= self.halves_bound
            && self.retirements <= self.retirements_bound
    }
}

/// What `connection` holds of what its peer sent, against the bounds of
/// its configuration: a fuzz target's view of a connection its endpoint
/// handed out, as [`Linked::held`] is of a pair's.
#[must_use]
pub fn held(connection: &Connection) -> Held {
    connection.held()
}

/// Whether `code` is one RFC 9000 section 20.1 lists, or a handshake's
/// alert as a `CRYPTO_ERROR`, other than `INTERNAL_ERROR`: what a peer's
/// frames may make an end close with. An end that fails inside, or closes
/// with a code of no one's, does not do what RFC 9000 asks of it.
#[must_use]
pub fn named(code: TransportErrorCode) -> bool {
    code != TransportErrorCode::INTERNAL_ERROR && code.listed()
}

/// A STREAM frame of stream `id` carrying `data` from `offset` on, its
/// offset and length written, and the end of the stream where `fin`: the
/// tests' frame of stream data for a pair.
#[cfg(test)]
pub(crate) fn stream_frame(id: StreamId, offset: u64, data: &[u8], fin: bool) -> Vec<u8> {
    use crate::coding::WriteCoded;

    let mut frame = Vec::new();
    for field in [0x0e | u64::from(fin), id.0, offset, data.len() as u64] {
        frame.write_var(field);
    }
    frame.extend_from_slice(data);
    frame
}

/// One end: its transport, its address, its connection and what the
/// application made of it.
#[derive(Debug)]
struct End {
    /// The transport.
    transport: Transport,
    /// Where it receives.
    address: SocketAddr,
    /// Its connection, once it has one.
    connection: Option<(ConnectionHandle, Connection)>,
    /// Why its connection was lost, once it was.
    lost: Option<Lost>,
    /// The streams its application reads: the starting end's own, and
    /// each its peer opened.
    streams: Vec<StreamId>,
    /// Whether its application reads the data as it comes rather than in
    /// order.
    unordered: bool,
    /// Whether its connection reported the handshake complete.
    connected: bool,
    /// Its connection's queue of retirements once the last packet handed
    /// to it was taken in ([`Held::retirements`]).
    queued: usize,
    /// The retirements of its connection that the packet's
    /// acknowledgements found lost and put back in the queue
    /// ([`requeued`]).
    requeued: usize,
}

/// What an end's connection has of the retirements of its peer's
/// connection IDs at one moment: those in flight, those queued, and the
/// packets it has found lost.
#[derive(Debug)]
struct Retiring {
    /// The sequence numbers in flight.
    in_flight: Vec<u64>,
    /// The sequence numbers queued.
    queued: Vec<u64>,
    /// The packets its connection found lost so far.
    lost: u64,
}

impl Retiring {
    /// `end`'s, nothing where it has no connection.
    fn of(end: &End) -> Self {
        let nothing = Self {
            in_flight: Vec::new(),
            queued: Vec::new(),
            lost: 0,
        };
        end.connection
            .as_ref()
            .map_or(nothing, |(_, connection)| Self {
                in_flight: connection
                    .retirements_in_flight()
                    .into_iter()
                    .map(|(_, sequence)| sequence)
                    .collect(),
                queued: connection.retirements_queued().to_vec(),
                lost: connection.stats().path.lost_packets,
            })
    }
}

/// How many times each sequence number comes in `numbers`.
fn counted(numbers: &[u64]) -> BTreeMap<u64, usize> {
    let mut counts = BTreeMap::new();
    for number in numbers {
        *counts.entry(*number).or_default() += 1;
    }
    counts
}

/// The retirements found lost from `before` to `after` and put back in the
/// queue: of each sequence number, no more times than it left flight, and
/// no more than it came into the queue. A retirement acknowledged leaves
/// flight and does not come back; one a peer's frame queues again while it
/// is in flight comes into the queue without leaving flight. Only the
/// taking in of a packet whose acknowledgements found packets lost may put
/// any back ([`Linked::handed`]).
fn requeued(before: &Retiring, after: &Retiring) -> usize {
    let still_in_flight = counted(&after.in_flight);
    let queued_before = counted(&before.queued);
    let queued_after = counted(&after.queued);
    counted(&before.in_flight)
        .into_iter()
        .map(|(sequence, times)| {
            let left = times.saturating_sub(still_in_flight.get(&sequence).copied().unwrap_or(0));
            let came = queued_after
                .get(&sequence)
                .copied()
                .unwrap_or(0)
                .saturating_sub(queued_before.get(&sequence).copied().unwrap_or(0));
            left.min(came)
        })
        .sum()
}

/// The link's two ends, connected.
#[derive(Debug)]
pub struct Linked {
    /// The answering end, then the starting end.
    ends: [End; 2],
    /// The pair's clock.
    now: Instant,
}

impl Linked {
    /// The two ends of a project's link, each of the link's transport on its
    /// profile, the starting end's connection to the answering end
    /// completed -- answered with a Retry, then accepted -- and its one
    /// bidirectional stream opened, nothing written on it; every draw of
    /// the ends made from `seed`.
    ///
    /// # Errors
    ///
    /// [`Unlinked`]: a transport, the connection or its handshake failed.
    pub fn connected(seed: u64) -> Result<Self, Unlinked> {
        let now = Instant::now();
        let link = Link::new(&ContactKey::new(SecretBox::new(Box::new(CONTACT_KEY))))
            .map_err(Unlinked::Keyed)?;
        let crypto = Cryptography::new(Arc::new(link), Vec::new());
        let many = NonZeroU32::MAX;
        let rate = Rate {
            per_second: many,
            burst: many,
        };
        let budgets = Budgets {
            per_source: rate,
            overall: rate,
            sources: NonZeroUsize::MAX,
            first_destinations: NonZeroUsize::MAX,
        };
        let end = |last: u8, port: u16, seed: u64| -> Result<End, Unlinked> {
            Ok(End {
                transport: Transport::seeded(&crypto, budgets, now, seed)
                    .map_err(Unlinked::Transported)?,
                address: SocketAddr::from(([127, 0, 0, last], port)),
                connection: None,
                lost: None,
                streams: Vec::new(),
                unordered: false,
                connected: false,
                queued: 0,
                requeued: 0,
            })
        };
        let mut linked = Self {
            ends: [end(2, 4433, seed)?, end(3, 50_000, seed.wrapping_add(1))?],
            now,
        };
        let answering = linked.ends[0].address;
        let started = linked.ends[1]
            .transport
            .connect(now, answering)
            .map_err(Unlinked::Unstarted)?;
        linked.ends[1].connection = Some(started);
        linked.settle();
        let connected = linked.ends.iter().all(|end| end.connected);
        let stream = linked.ends[1]
            .connection
            .as_mut()
            .filter(|_| connected)
            .and_then(|(_, connection)| connection.streams().open(Dir::Bi))
            .ok_or(Unlinked::Unconnected)?;
        linked.ends[1].streams.push(stream);
        Ok(linked)
    }

    /// From now on the application of `role` reads its streams as the data
    /// comes, no longer in order.
    pub fn read_unordered(&mut self, role: Role) {
        self.ends[role.index()].unordered = true;
    }

    /// `frames`, as many of their bytes as one packet has room for, in a
    /// 1-RTT packet protected under the keys of the end other than `to`,
    /// handed to `to`'s transport, both ends then run until neither has
    /// more to send. Where the sending end's keys may protect no more --
    /// past their confidentiality limit, some millions of packets -- no
    /// packet is made, and the ends only run.
    pub fn deliver(&mut self, to: Role, frames: &[u8]) {
        let now = self.now;
        let from = &mut self.ends[to.other().index()];
        let address = from.address;
        if let Some(packet) = from
            .connection
            .as_mut()
            .and_then(|(_, connection)| connection.forged(now, SpaceId::Data, frames, 0))
        {
            self.handed(to.index(), address, &packet);
        }
        self.settle();
    }

    /// `datagram` as it came, from the address of the end other than `to`,
    /// handed to `to`'s transport, both ends then run until neither has
    /// more to send: the path on which the packet protection itself is read.
    pub fn receive(&mut self, to: Role, datagram: &[u8]) {
        let address = self.ends[to.other().index()].address;
        self.handed(to.index(), address, datagram);
        self.settle();
    }

    /// The application of `role` takes every stream its peer opened and
    /// reads every stream it knows to its end, in order or as the data
    /// comes ([`Self::read_unordered`]), returning the credit; both ends
    /// then run until neither has more to send. Answers how many bytes it
    /// read.
    pub fn read(&mut self, role: Role) -> usize {
        let end = &mut self.ends[role.index()];
        let ordered = !end.unordered;
        let mut read = 0;
        if let Some((_, connection)) = end.connection.as_mut() {
            for dir in [Dir::Bi, Dir::Uni] {
                while let Some(stream) = connection.streams().accept(dir) {
                    end.streams.push(stream);
                }
            }
            for stream in &end.streams {
                let mut receiving = connection.recv_stream(*stream);
                let Ok(mut chunks) = receiving.read(ordered) else {
                    continue;
                };
                while let Ok(Some(chunk)) = chunks.next(usize::MAX) {
                    read += chunk.bytes.len();
                }
                let _ = chunks.release();
            }
        }
        self.settle();
        read
    }

    /// Time passes, `duration` of it: each end's timers that fall due run,
    /// and both ends then run until neither has more to send.
    pub fn wait(&mut self, duration: Duration) {
        self.now += duration;
        self.settle();
    }

    /// What the end of `role` holds of what its peer sent; its queue of
    /// retirements as the last packet handed to it left it.
    #[must_use]
    pub fn held(&self, role: Role) -> Held {
        let end = &self.ends[role.index()];
        end.connection
            .as_ref()
            .map_or_else(Held::default, |(_, connection)| {
                let mut held = connection.held();
                held.retirements = end.queued;
                held.retirements_bound = held.retirements_bound.saturating_add(end.requeued);
                held
            })
    }

    /// Why the connection of `role` was lost, once it was.
    #[must_use]
    pub fn lost(&self, role: Role) -> Option<&Lost> {
        self.ends[role.index()].lost.as_ref()
    }

    /// Hands `datagram` from `from` to end `at` as [`Self::take_in`] does,
    /// noting its connection's retirements queued once it was taken in and
    /// those of them its acknowledgements found lost, before the ends run
    /// on ([`Held::retirements`]).
    fn handed(&mut self, at: usize, from: SocketAddr, datagram: &[u8]) {
        let before = Retiring::of(&self.ends[at]);
        let _ = self.take_in(at, from, datagram);
        let end = &mut self.ends[at];
        let after = Retiring::of(end);
        end.queued = after.queued.len();
        end.requeued = if after.lost > before.lost {
            requeued(&before, &after)
        } else {
            0
        };
    }

    /// Hands `datagram`, which came from `from`, to end `at`'s transport,
    /// and what the transport answers to the connection it is for or back
    /// on the way; answers what is to be sent back.
    fn take_in(&mut self, at: usize, from: SocketAddr, datagram: &[u8]) -> Option<Vec<u8>> {
        let now = self.now;
        let end = &mut self.ends[at];
        let mut answer = Vec::new();
        match end
            .transport
            .receive(now, from, None, None, BytesMut::from(datagram), &mut answer)
        {
            Received::Event(handle, event) => {
                if let Some((known, connection)) = end.connection.as_mut()
                    && *known == handle
                {
                    connection.handle_event(event);
                }
                None
            }
            Received::Accepted(handle, connection) => {
                end.connection = Some((handle, *connection));
                None
            }
            Received::Retried(transmit) | Received::Answered(transmit) => {
                answer.truncate(transmit.size);
                Some(answer)
            }
            Received::Dropped(_) | Received::Ignored => None,
        }
    }

    /// Runs both ends until neither has more to send, at most [`ROUNDS`]
    /// rounds: each end's due timers, its connection's events to its
    /// endpoint and back, its events for the application, and what it
    /// sends, taken in at once by the other end.
    fn settle(&mut self) {
        for _ in 0..ROUNDS {
            let mut flights = Vec::new();
            let mut timed = false;
            for at in 0..2 {
                let now = self.now;
                let end = &mut self.ends[at];
                let Some((handle, connection)) = end.connection.as_mut() else {
                    continue;
                };
                if connection.poll_timeout().is_some_and(|due| due <= now) {
                    connection.handle_timeout(now);
                    timed = true;
                }
                while let Some(event) = connection.poll_endpoint_events() {
                    if let Some(back) = end.transport.handle_event(*handle, event) {
                        connection.handle_event(back);
                    }
                }
                while let Some(event) = connection.poll() {
                    match event {
                        Event::Connected => end.connected = true,
                        Event::ConnectionLost { reason } => end.lost = Some(reason),
                        Event::HandshakeDataReady | Event::Stream(_) => {}
                    }
                }
                let mut buffer = Vec::new();
                while let Some(transmit) = connection.poll_transmit(now, 1, &mut buffer) {
                    buffer.truncate(transmit.size);
                    flights.push((1 - at, end.address, std::mem::take(&mut buffer)));
                }
            }
            if flights.is_empty() && !timed {
                return;
            }
            for (to, from, datagram) in flights {
                if let Some(answer) = self.take_in(to, from, &datagram) {
                    let back = self.ends[to].address;
                    let _ = self.take_in(1 - to, back, &answer);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
