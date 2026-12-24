// SPDX-License-Identifier: Apache-2.0

//! An IPv4 link-local address (RFC 3927), for a link whose network has no
//! DHCP server: a laptop on a cable to another, a printer's network. One state
//! machine, which decides and does nothing, on the pattern of n-acd: an
//! address chosen, probed by conflict detection as a lease is
//! ([`crate::acd`], [`Authority::Learnt`]), claimed, defended, and another
//! chosen where one conflicts.
//!
//! The addresses are chosen as RFC 3927 (section 2.1) says: from
//! 169.254.1.0 to 169.254.254.255, by a generator seeded from the card's
//! address, so that a card chooses the same address each time it comes to a
//! network -- and, with the random card address a foreign network is given
//! ([`crate::privacy`]), one no network can follow it by. After ten
//! conflicts in a row, one address is tried a minute (section 2.2.1's
//! `MAX_CONFLICTS` and `RATE_LIMIT_INTERVAL`).
//!
//! Whether a link runs it is the Network Manager's to decide: where the DHCP
//! client says no server answers ([`crate::client::Output::Unanswered`]), and
//! given up once a lease is bound, as a routable address is preferred
//! (section 1.9).

use std::net::Ipv4Addr;
use std::time::Duration;

use crate::Randomness;
use crate::acd::{self, Authority, Detector};
use crate::arp::Packet;
use crate::message::HardwareAddress;

/// The first address of the range (RFC 3927, section 2.1).
const FIRST: u32 = u32::from_be_bytes([169, 254, 1, 0]);

/// How many addresses the range holds: 169.254.1.0 to 169.254.254.255.
const COUNT: u64 = 254 * 256;

/// How many conflicts in a row before one address is tried a minute.
const MOST_CONFLICTS: u32 = 10;

/// The time between addresses tried after [`MOST_CONFLICTS`].
const RATE_LIMIT_INTERVAL: Duration = Duration::from_secs(60);

/// What the machine is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Input {
    /// It starts, the link able to send or not.
    Started {
        /// Whether the link can send, as [`acd::Input::Started`] reads it.
        transmits: bool,
    },
    /// Whether the link can send changed.
    Transmits(bool),
    /// An ARP packet was heard on the link.
    Heard(Packet),
    /// The time it asked to be woken at came.
    Woken,
}

/// What it asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Output {
    /// Send this packet.
    Send(Packet),
    /// Wake it at this time.
    Wake(Duration),
    /// This address is the link's: configure it, its prefix /16.
    Claimed(Ipv4Addr),
    /// This address, claimed before, must be given up.
    Lost(Ipv4Addr),
}

/// The link-local address of one card.
#[derive(Debug, Clone)]
pub struct LinkLocal {
    hardware: HardwareAddress,
    generator: Generator,
    detector: Detector,
    address: Ipv4Addr,
    /// Conflicts in a row.
    conflicts: u32,
    /// Whether the link can send.
    transmits: bool,
    /// When the next address may be tried, where they are rate-limited.
    held_until: Option<Duration>,
}

impl LinkLocal {
    /// The link-local address of the card `hardware`, its first candidate
    /// chosen.
    #[must_use]
    pub fn new(hardware: HardwareAddress) -> Self {
        let mut generator = Generator::seeded(hardware);
        let address = generator.candidate();
        Self {
            hardware,
            generator,
            detector: Detector::new(address, hardware, Authority::Learnt),
            address,
            conflicts: 0,
            transmits: false,
            held_until: None,
        }
    }

    /// The address it tries or holds.
    #[must_use]
    pub fn address(&self) -> Ipv4Addr {
        self.address
    }

    /// What `input` at `now` asks.
    pub fn step(
        &mut self,
        now: Duration,
        input: Input,
        random: &mut dyn Randomness,
    ) -> Vec<Output> {
        let input = match input {
            // Rate-limited, the next address waits for its minute whatever
            // the link does.
            Input::Started { transmits } | Input::Transmits(transmits)
                if self.held_until.is_some() =>
            {
                self.transmits = transmits;
                return Vec::new();
            }
            Input::Started { transmits } => {
                self.transmits = transmits;
                acd::Input::Started { transmits }
            }
            Input::Transmits(transmits) => {
                self.transmits = transmits;
                acd::Input::Transmits(transmits)
            }
            Input::Heard(packet) => acd::Input::Heard(packet),
            Input::Woken => {
                if self.held_until.is_some_and(|until| now >= until) {
                    self.held_until = None;
                    return self.detected(
                        now,
                        acd::Input::Started {
                            transmits: self.transmits,
                        },
                        random,
                    );
                }
                acd::Input::Woken
            }
        };
        self.detected(now, input, random)
    }

    /// What the detector answers to `input`, as this machine's outputs: on a
    /// conflict, the next address tried.
    fn detected(
        &mut self,
        now: Duration,
        input: acd::Input,
        random: &mut dyn Randomness,
    ) -> Vec<Output> {
        let mut out = Vec::new();
        for output in self.detector.step(now, input, random) {
            match output {
                acd::Output::Send(packet) => out.push(Output::Send(packet)),
                acd::Output::Wake(at) => out.push(Output::Wake(at)),
                acd::Output::Usable => {
                    self.conflicts = 0;
                    out.push(Output::Claimed(self.address));
                }
                acd::Output::GiveUp => out.push(Output::Lost(self.address)),
                acd::Output::Conflict { .. } => {}
            }
        }
        if self.detector.has_ended() {
            self.conflicts += 1;
            self.address = self.generator.candidate();
            self.detector = Detector::new(self.address, self.hardware, Authority::Learnt);
            if self.conflicts >= MOST_CONFLICTS {
                let until = now + RATE_LIMIT_INTERVAL;
                self.held_until = Some(until);
                out.push(Output::Wake(until));
            } else {
                out.extend(self.detected(
                    now,
                    acd::Input::Started {
                        transmits: self.transmits,
                    },
                    random,
                ));
            }
        }
        out
    }
}

/// The generator of candidate addresses: `SplitMix64`, seeded from the
/// card's address -- a choice that need be unpredictable to nobody, only
/// spread over the range and the same for the same card (RFC 3927, section
/// 2.1).
#[derive(Debug, Clone)]
struct Generator(u64);

impl Generator {
    /// Seeded from `hardware`.
    fn seeded(hardware: HardwareAddress) -> Self {
        let mut seed = [0u8; 8];
        seed[2..].copy_from_slice(&hardware.0);
        Self(u64::from_be_bytes(seed))
    }

    /// The next candidate.
    fn candidate(&mut self) -> Ipv4Addr {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        // Below the range's count, which fits.
        let offset = u32::try_from(z % COUNT).unwrap_or(0);
        Ipv4Addr::from(FIRST + offset)
    }
}
