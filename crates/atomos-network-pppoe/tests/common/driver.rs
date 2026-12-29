// SPDX-License-Identifier: Apache-2.0

//! A small driver of the client over a wire of real frames, in real time:
//! what the network manager's engine is to the client, as a test needs it.
//! Discovery's frames go onto the wire as they are; the session's PPP
//! packets go into session frames to the concentrator, and a session frame
//! that comes from it in the session is handed over as the kernel's
//! channel would hand it -- any other is passed by, as the kernel does.
//! The timers are deadlines on the test's clock; the watch is told how long
//! nothing came.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use atomos_network_pppoe::{Action, Client, Established, Event, Fact, Randomness, Timer};
use atomos_packet::ethernet::{self, Address};
use atomos_pppoe::session;

/// A wire frames are sent and received on.
pub(crate) trait Wire {
    /// `frame`, sent.
    fn send(&mut self, frame: &[u8]);
    /// The next frame, where one comes within `within`.
    fn receive(&mut self, within: Duration) -> Option<Vec<u8>>;
}

/// A client driven over a wire, each step drawing from `random`.
pub(crate) struct Driver<W, R> {
    pub(crate) client: Client,
    pub(crate) random: R,
    pub(crate) wire: W,
    hardware: Address,
    timers: BTreeMap<String, (Timer, Instant)>,
    established: Option<Established>,
    received: Instant,
    /// When the driver began: its clock's start.
    began: Instant,
    pub(crate) facts: Vec<Fact>,
    pub(crate) sent: usize,
}

impl<W: Wire, R: Randomness> Driver<W, R> {
    /// `client`, whose card is `hardware`, over `wire`, drawing from
    /// `random`.
    pub(crate) fn new(client: Client, random: R, hardware: Address, wire: W) -> Self {
        Self {
            client,
            random,
            wire,
            hardware,
            timers: BTreeMap::new(),
            established: None,
            received: Instant::now(),
            began: Instant::now(),
            facts: Vec::new(),
            sent: 0,
        }
    }

    /// `event` handed to the client, and what it asked done.
    pub(crate) fn handle(&mut self, event: Event<'_>) {
        let now = self.began.elapsed();
        for action in self.client.step(now, event, &mut self.random) {
            match action {
                Action::SendDiscovery(frame) => {
                    self.sent += 1;
                    self.wire.send(&frame);
                }
                Action::SendPpp(packet) => {
                    if let Some(established) = &self.established {
                        self.sent += 1;
                        let frame = ethernet::write(
                            established.concentrator,
                            self.hardware,
                            ethernet::PPPOE_SESSION,
                            &session::write(established.session, packet.bytes()),
                        );
                        self.wire.send(&frame);
                    }
                }
                Action::Arm(timer, after) => {
                    self.timers
                        .insert(format!("{timer:?}"), (timer, Instant::now() + after));
                }
                Action::Disarm(timer) => {
                    self.timers.remove(&format!("{timer:?}"));
                }
                Action::Report(fact) => {
                    match &fact {
                        Fact::Discovered(established) => {
                            self.established = Some(established.clone());
                        }
                        Fact::Ended { .. } => self.established = None,
                        _ => {}
                    }
                    self.facts.push(fact);
                }
            }
        }
    }

    /// Frames and timers, until `done` says the facts so far are what was
    /// waited for, or `within` passed: whether they were.
    pub(crate) fn until(&mut self, within: Duration, done: impl Fn(&[Fact]) -> bool) -> bool {
        let end = Instant::now() + within;
        while !done(&self.facts) {
            let now = Instant::now();
            if now >= end {
                return false;
            }
            let next = self
                .timers
                .values()
                .map(|(timer, at)| (*at, *timer))
                .min_by_key(|(at, _)| *at);
            if let Some((at, timer)) = next
                && at <= now
            {
                self.timers.remove(&format!("{timer:?}"));
                if timer == Timer::Echo {
                    let received_idle = now.duration_since(self.received);
                    self.handle(Event::EchoDue { received_idle });
                } else {
                    self.handle(Event::Expired(timer));
                }
                continue;
            }
            let wait = next.map_or(end, |(at, _)| at.min(end)).duration_since(now);
            let Some(frame) = self.wire.receive(wait) else {
                continue;
            };
            self.frame(&frame);
        }
        true
    }

    /// A frame from the wire, handed over as what it is.
    fn frame(&mut self, frame: &[u8]) {
        let Ok(read) = ethernet::read(frame) else {
            return;
        };
        if read.destination != self.hardware && read.destination != ethernet::BROADCAST {
            return;
        }
        match read.ethertype {
            ethernet::PPPOE_DISCOVERY => self.handle(Event::Discovery(frame)),
            ethernet::PPPOE_SESSION => {
                let Some(established) = &self.established else {
                    return;
                };
                let Ok(packet) = session::read(read.payload) else {
                    return;
                };
                if read.source == established.concentrator && packet.session == established.session
                {
                    self.received = Instant::now();
                    let ppp = packet.ppp.to_vec();
                    self.handle(Event::Ppp(&ppp));
                }
            }
            _ => {}
        }
    }
}
