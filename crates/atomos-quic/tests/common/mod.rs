// SPDX-License-Identifier: Apache-2.0

//! Two ends of the link's transport and the network between them, in one
//! process and on a clock of the test's own: each datagram an end sends is
//! delivered to the other after the path's delay, or lost, duplicated or
//! held back behind later ones, as the faults the world was made with say,
//! drawn from a seed so that every run is the same run.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroUsize};
use std::sync::Arc;
use std::time::{Duration, Instant};

use atomos_cryptography::quic::{ContactKey, Link};
use atomos_quic::crypto::Cryptography;
use atomos_quic::link::{Received, Transport};
use atomos_quic::prefilter::{Budgets, Dropped, Rate};
use atomos_quic::{Connection, ConnectionHandle, Event};
use atomos_secret::SecretBox;
use atomos_syscall_process::random::Seeded;
use bytes::BytesMut;

/// The cryptography of the project whose contact key is 32 times `byte`.
pub(crate) fn crypto(byte: u8) -> Cryptography {
    let link = Link::new(&ContactKey::new(SecretBox::new(Box::new([byte; 32]))))
        .expect("the link's keys are made");
    Cryptography::new(Arc::new(link), Vec::new())
}

/// A rate of `per_second`, `burst` at once.
pub(crate) fn rate(per_second: u32, burst: u32) -> Rate {
    Rate {
        per_second: NonZeroU32::new(per_second).expect("a rate"),
        burst: NonZeroU32::new(burst).expect("a burst"),
    }
}

/// Budgets wide enough that no test but one of them meets them.
pub(crate) fn wide() -> Budgets {
    Budgets {
        per_source: rate(1_000_000, 1_000_000),
        overall: rate(1_000_000, 1_000_000),
        sources: NonZeroUsize::new(1_000).expect("a thousand is not nought"),
        first_destinations: NonZeroUsize::new(1_000).expect("a thousand is not nought"),
    }
}

/// Faults of the path between the ends, each in thousandths of the
/// datagrams sent.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Faults {
    /// Lost.
    pub(crate) lost: u64,
    /// Held back behind later ones by one more delay.
    pub(crate) reordered: u64,
    /// Delivered twice.
    pub(crate) duplicated: u64,
}

/// One end: its transport, its address and its connections.
pub(crate) struct End {
    /// The transport.
    pub(crate) transport: Transport,
    /// Where it receives.
    pub(crate) address: SocketAddr,
    /// Its connections, by their handles.
    pub(crate) connections: BTreeMap<ConnectionHandle, Connection>,
    /// Every event its connections gave, by connection.
    pub(crate) events: Vec<(ConnectionHandle, Event)>,
    /// What its pre-filter dropped.
    pub(crate) dropped: Vec<Dropped>,
    /// How many Retries it sent.
    pub(crate) retried: usize,
    /// How many attempts it accepted.
    pub(crate) accepted: usize,
    /// How many bytes it sent.
    pub(crate) sent: u64,
}

/// A datagram on its way.
struct Flight {
    /// When it arrives.
    at: Instant,
    /// Which end it arrives at, by index.
    to: usize,
    /// Where it came from.
    from: SocketAddr,
    /// Its bytes.
    bytes: Vec<u8>,
}

/// The two ends and the path between them.
pub(crate) struct World {
    /// The ends: the answering one first.
    pub(crate) ends: [End; 2],
    /// The world's clock.
    pub(crate) now: Instant,
    /// The path's delay one way.
    pub(crate) delay: Duration,
    /// Its faults.
    faults: Faults,
    /// What decides each fault.
    draws: Seeded,
    /// The datagrams on their way.
    flights: Vec<Flight>,
}

impl World {
    /// An answering end of project `answering` at 127.0.0.2 and a starting
    /// one of project `starting` at 127.0.0.3, the answering one's budgets
    /// `budgets`, on a path of 10 ms one way with `faults` drawn from
    /// `seed`.
    pub(crate) fn new(
        answering: u8,
        starting: u8,
        budgets: Budgets,
        faults: Faults,
        seed: u64,
    ) -> Self {
        let now = Instant::now();
        let end = |byte: u8, budgets: Budgets, last: u8, port: u16| End {
            transport: Transport::new(&crypto(byte), budgets, now).expect("the transport"),
            address: SocketAddr::from(([127, 0, 0, last], port)),
            connections: BTreeMap::new(),
            events: Vec::new(),
            dropped: Vec::new(),
            retried: 0,
            accepted: 0,
            sent: 0,
        };
        Self {
            ends: [
                end(answering, budgets, 2, 4433),
                end(starting, wide(), 3, 50_000),
            ],
            now,
            delay: Duration::from_millis(10),
            faults,
            draws: Seeded::new(seed),
            flights: Vec::new(),
        }
    }

    /// The starting end begins a connection to the answering one.
    pub(crate) fn connect(&mut self) -> ConnectionHandle {
        let remote = self.ends[0].address;
        let (handle, connection) = self.ends[1]
            .transport
            .connect(self.now, remote)
            .expect("the connection starts");
        self.ends[1].connections.insert(handle, connection);
        handle
    }

    /// Sends `bytes` from `from` to end `to`, through the path's faults.
    pub(crate) fn send(&mut self, from: SocketAddr, to: usize, bytes: &[u8]) {
        if self.draws.up_to(1_000) < self.faults.lost {
            return;
        }
        let mut at = self.now + self.delay;
        if self.draws.up_to(1_000) < self.faults.reordered {
            at += self.delay;
        }
        let copies = if self.draws.up_to(1_000) < self.faults.duplicated {
            2
        } else {
            1
        };
        for _ in 0..copies {
            self.flights.push(Flight {
                at,
                to,
                from,
                bytes: bytes.to_vec(),
            });
        }
    }

    /// Delivers `bytes` from `from` to end `to` at once, past the path.
    pub(crate) fn deliver(&mut self, from: SocketAddr, to: usize, bytes: &[u8]) {
        let mut answer = Vec::new();
        let now = self.now;
        let end = &mut self.ends[to];
        let received =
            end.transport
                .receive(now, from, None, None, BytesMut::from(bytes), &mut answer);
        match received {
            Received::Dropped(dropped) => end.dropped.push(dropped),
            Received::Event(handle, event) => {
                if let Some(connection) = end.connections.get_mut(&handle) {
                    connection.handle_event(event);
                }
            }
            Received::Accepted(handle, connection) => {
                end.accepted += 1;
                end.connections.insert(handle, *connection);
            }
            Received::Retried(transmit) => {
                end.retried += 1;
                answer.truncate(transmit.size);
                end.sent += transmit.size as u64;
                let address = end.address;
                let back = self.index(transmit.destination);
                if let Some(back) = back {
                    self.send(address, back, &answer);
                }
            }
            Received::Answered(transmit) => {
                answer.truncate(transmit.size);
                end.sent += transmit.size as u64;
                let address = end.address;
                if let Some(back) = self.index(transmit.destination) {
                    self.send(address, back, &answer);
                }
            }
            Received::Ignored => {}
        }
    }

    /// Loses `thousandths` of every datagram sent from now on.
    pub(crate) fn lose(&mut self, thousandths: u64) {
        self.faults.lost = thousandths;
    }

    /// Takes off the path every datagram on its way to end `to`.
    pub(crate) fn take(&mut self, to: usize) -> Vec<Vec<u8>> {
        let (taken, rest): (Vec<Flight>, Vec<Flight>) = std::mem::take(&mut self.flights)
            .into_iter()
            .partition(|flight| flight.to == to);
        self.flights = rest;
        taken.into_iter().map(|flight| flight.bytes).collect()
    }

    /// The end at `address`, by index.
    fn index(&self, address: SocketAddr) -> Option<usize> {
        self.ends.iter().position(|end| end.address == address)
    }

    /// Lets every connection of every end run at the world's time: its
    /// timers, its events to its endpoint and back, and what it sends.
    fn drive(&mut self) {
        for at in 0..2 {
            let now = self.now;
            let mut outgoing = Vec::new();
            let end = &mut self.ends[at];
            let handles: Vec<ConnectionHandle> = end.connections.keys().copied().collect();
            for handle in handles {
                let Some(connection) = end.connections.get_mut(&handle) else {
                    continue;
                };
                if connection.poll_timeout().is_some_and(|due| due <= now) {
                    connection.handle_timeout(now);
                }
                while let Some(event) = connection.poll_endpoint_events() {
                    if let Some(back) = end.transport.handle_event(handle, event) {
                        connection.handle_event(back);
                    }
                }
                while let Some(event) = connection.poll() {
                    end.events.push((handle, event));
                }
                let mut buffer = Vec::new();
                while let Some(transmit) = connection.poll_transmit(now, 1, &mut buffer) {
                    buffer.truncate(transmit.size);
                    outgoing.push((transmit.destination, std::mem::take(&mut buffer)));
                }
                if connection.is_drained() {
                    end.connections.remove(&handle);
                }
            }
            let from = self.ends[at].address;
            for (destination, bytes) in outgoing {
                self.ends[at].sent += bytes.len() as u64;
                if let Some(to) = self.index(destination) {
                    self.send(from, to, &bytes);
                }
            }
        }
    }

    /// The next moment anything is due: a datagram's arrival or a timer.
    fn next(&mut self) -> Option<Instant> {
        let flights = self.flights.iter().map(|flight| flight.at).min();
        let timers = self
            .ends
            .iter_mut()
            .flat_map(|end| end.connections.values_mut())
            .filter_map(Connection::poll_timeout)
            .min();
        flights.into_iter().chain(timers).min()
    }

    /// Runs the world until `done` holds or `limit` of its time has passed;
    /// answers whether `done` held. What `done` did to a connection -- data
    /// written, a stream read and its credit given back -- is sent at once,
    /// as an application's connection driver sends it when woken: left to
    /// the next timer, a window's credit waited for the idle timeout.
    pub(crate) fn run(&mut self, limit: Duration, mut done: impl FnMut(&mut Self) -> bool) -> bool {
        let end = self.now + limit;
        loop {
            self.drive();
            if done(self) {
                return true;
            }
            self.drive();
            let Some(next) = self.next() else {
                return false;
            };
            if next > end {
                return false;
            }
            self.now = self.now.max(next);
            let (due, later): (Vec<Flight>, Vec<Flight>) = std::mem::take(&mut self.flights)
                .into_iter()
                .partition(|flight| flight.at <= self.now);
            self.flights = later;
            for flight in due {
                self.deliver(flight.from, flight.to, &flight.bytes);
            }
        }
    }

    /// Whether end `at` has connection `handle`'s event `Connected`.
    pub(crate) fn connected(&self, at: usize) -> bool {
        self.ends[at]
            .events
            .iter()
            .any(|(_, event)| matches!(event, Event::Connected))
    }
}
