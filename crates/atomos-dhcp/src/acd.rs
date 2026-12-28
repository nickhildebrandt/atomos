// SPDX-License-Identifier: Apache-2.0

//! Address conflict detection (RFC 5227) by the authority over an address
//! (roadmap M21.8, the research's rule set of section 3.4): one state
//! machine for one address on one card, which decides and does nothing --
//! it says which ARP packets to send, when to be woken, and when the address
//! may be used or must be given up.
//!
//! What a machine does on a conflict depends on whose the address is, which
//! the plan decides and nothing guesses:
//!
//! | [`Authority`] | Used | Probed | Announced | On a conflict |
//! | --- | --- | --- | --- | --- |
//! | [`Authoritative`](Authority::Authoritative): the machine is the network's authority -- its gateway, its DHCP server (section 2.4(c)) | at once, whatever the link | never | twice, 2 s apart, once the link can send, and again after each time it could not | defended, once in ten seconds at most, and said each time; never given up |
//! | [`Learnt`](Authority::Learnt): a lease, new | after the probe | three probes in 0.45 s at most | twice, 100 ms apart | during the probe: a conflict, which the client declines; later defended once, and given up at a second within ten seconds (section 2.4(b)) |
//! | [`Confirmed`](Authority::Confirmed): the lease the card holds, confirmed by a server -- renewed or rebound to the same address; one asked for again by INIT-REBOOT, remembered or held as the carrier came back, is learnt, as a link newly connected probes (section 2.1) | at once | never | twice, 100 ms apart | as learnt |
//! | [`Manual`](Authority::Manual): written for a network the machine is not the authority of | at once where the link cannot send, after the probe where it can | as learnt, once the link can send | twice, 2 s apart | given up (section 2.1: a host must not use a conflicting address) |
//!
//! No state waits for the link without end: an authoritative or manual
//! address is used whether or not the link can send, and a learnt one only
//! follows a server's acknowledgement, which a link that cannot send never
//! brings -- what NetworkManager's detection did not hold, which kept a bond
//! without a partner without its addresses for good (F-1).
//!
//! The probe is RFC 5227's, faster (section 1.3 lets a link's timers
//! differ): the first probe within 50 ms, the next two 50 to 100 ms apart,
//! then 150 ms of listening -- of the same order as Android's -- rather than
//! the RFC's one to seven seconds a laptop waits for nothing on every
//! network it joins.
//!
//! The probe is also [`Probe`] alone, the one prober of atomos's: what a
//! detector runs before a learnt or manual address is used, and what the
//! DHCP server ([`crate::server`]) runs before it offers an address no record
//! of its own vouches for -- the same packets, the same times, the same
//! reading of what answers, never a second writer of ARP's probes.

use std::net::Ipv4Addr;
use std::time::Duration;

use atomos_hardware_address::HardwareAddress;
use atomos_packet::arp::{Operation, Packet};

use crate::Randomness;

/// How many probes are sent.
const PROBES: u8 = 3;

/// The longest the first probe waits, at random.
const FIRST_PROBE: Duration = Duration::from_millis(50);

/// The least and the most between probes, at random between them.
const PROBE_MINIMUM: Duration = Duration::from_millis(50);
const PROBE_MAXIMUM: Duration = Duration::from_millis(100);

/// How long the last probe is listened after.
const LISTEN: Duration = Duration::from_millis(150);

/// The longest a probe takes, from its start to its verdict: the first
/// probe's wait, the waits between the probes at their longest, and the
/// listening after the last.
pub const PROBE_LONGEST: Duration = FIRST_PROBE
    .saturating_add(PROBE_MAXIMUM.saturating_mul(PROBES as u32 - 1))
    .saturating_add(LISTEN);

/// Between announcements of a learnt address, and of any other (RFC 5227's
/// `ANNOUNCE_INTERVAL`).
const LEARNT_ANNOUNCE_INTERVAL: Duration = Duration::from_millis(100);
const ANNOUNCE_INTERVAL: Duration = Duration::from_secs(2);

/// The least time between two defences (RFC 5227's `DEFEND_INTERVAL`).
pub const DEFEND_INTERVAL: Duration = Duration::from_secs(10);

/// Whose an address is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Authority {
    /// The machine is the network's authority for it.
    Authoritative,
    /// A lease, new.
    Learnt,
    /// A lease the same server confirmed on a network the machine
    /// recognised.
    Confirmed,
    /// Written for a network the machine is not the authority of.
    Manual,
}

impl Authority {
    /// The time between its announcements.
    fn announce_interval(self) -> Duration {
        match self {
            Self::Learnt | Self::Confirmed => LEARNT_ANNOUNCE_INTERVAL,
            Self::Authoritative | Self::Manual => ANNOUNCE_INTERVAL,
        }
    }
}

/// What the detector is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Input {
    /// It starts, the link able to send or not.
    Started {
        /// Whether the link can send, as the one rule of atomos says
        /// (`atomos_netlink::route::KernelLink::transmits`, REQ-NETLINK-9):
        /// up, its carrier on, and its operational state up -- or unknown on
        /// a kind of link that never states its operation. A wire's end is
        /// unknown for a moment after it is made, and sends nothing then.
        transmits: bool,
    },
    /// Whether the link can send changed, by the same rule.
    Transmits(bool),
    /// An ARP packet was heard on the link.
    Heard(Packet),
    /// The time it asked to be woken at came.
    Woken,
}

/// What the detector asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Output {
    /// Send this packet.
    Send(Packet),
    /// Wake it at this time.
    Wake(Duration),
    /// The address may be used.
    Usable,
    /// Another card claims the address: the alarm, and for a probe the
    /// end of it.
    Conflict {
        /// The other card.
        by: HardwareAddress,
    },
    /// The address must be given up.
    GiveUp,
}

/// RFC 5227's probe of one address from one card (section 2.1.1), alone:
/// three probes, the first within 50 ms and the next two 50 to 100 ms
/// apart, then 150 ms of listening -- [`PROBE_LONGEST`] at most -- and the
/// address claimed where another card says it is its own or probes for it
/// meanwhile. It decides and does nothing: it says which packets to send
/// and when to be woken, and what it found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Probe {
    address: Ipv4Addr,
    hardware: HardwareAddress,
    /// How many probes were sent.
    sent: u8,
    /// When it is to be woken.
    wake: Duration,
}

/// What a probe asks, or found, as it is woken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probed {
    /// Send this packet, and wake the probe at this time.
    Send(Packet, Duration),
    /// Nothing answered: no other card claims the address.
    Unanswered,
}

impl Probe {
    /// The probe of `address` from the card `hardware`, begun at `now`, its
    /// first packet within 50 ms at random: the time to wake it at is
    /// [`Probe::wake`].
    #[must_use]
    pub fn begun(
        address: Ipv4Addr,
        hardware: HardwareAddress,
        now: Duration,
        random: &mut dyn Randomness,
    ) -> Self {
        Self {
            address,
            hardware,
            sent: 0,
            wake: now + between(Duration::ZERO, FIRST_PROBE, random),
        }
    }

    /// When it is to be woken.
    #[must_use]
    pub fn wake(&self) -> Duration {
        self.wake
    }

    /// Woken at `now`: its next probe and when to wake it after, or that
    /// nothing answered once the last was listened after.
    pub fn woken(&mut self, now: Duration, random: &mut dyn Randomness) -> Probed {
        if self.sent >= PROBES {
            return Probed::Unanswered;
        }
        let after = if self.sent + 1 < PROBES {
            between(PROBE_MINIMUM, PROBE_MAXIMUM, random)
        } else {
            LISTEN
        };
        self.sent += 1;
        self.wake = now + after;
        Probed::Send(Packet::probe(self.hardware.0, self.address), self.wake)
    }

    /// The card that claims the address by `packet`, if one does: a packet
    /// of another card's that says the address is its own -- a reply to the
    /// probe, an announcement, any request from it -- or another card's
    /// probe for it meanwhile (section 2.1.1). The probe's own card is never
    /// one.
    #[must_use]
    pub fn claimant(&self, packet: &Packet) -> Option<HardwareAddress> {
        if packet.sender_hardware == self.hardware.0 {
            return None;
        }
        let claims = packet.sender_address == self.address;
        let probes = packet.operation == Operation::Request
            && packet.sender_address.is_unspecified()
            && packet.target_address == self.address;
        (claims || probes).then_some(HardwareAddress(packet.sender_hardware))
    }
}

/// Where the detector is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Waiting for the link to send before it probes.
    Waiting,
    /// Probing.
    Probing(Probe),
    /// Used, its first announcement sent and the second, the last
    /// (RFC 5227's `ANNOUNCE_NUM` of two), to come.
    Announcing,
    /// Used, and announced or waiting to announce until the link sends.
    Held,
    /// Ended: by a conflict during the probe, or given up.
    Ended,
}

/// The detector of one address on one card.
#[derive(Debug, Clone)]
pub struct Detector {
    address: Ipv4Addr,
    hardware: HardwareAddress,
    authority: Authority,
    state: State,
    /// Whether the link can send.
    transmits: bool,
    /// Whether the address may be used yet.
    usable: bool,
    /// When it is to be woken.
    wake: Option<Duration>,
    /// When it defended the address last.
    defended: Option<Duration>,
    /// Whether a manual address, used while the link could not send, is
    /// still to be probed.
    unprobed: bool,
}

impl Detector {
    /// The detector of `address` on the card `hardware`, whose authority is
    /// `authority`.
    #[must_use]
    pub fn new(address: Ipv4Addr, hardware: HardwareAddress, authority: Authority) -> Self {
        Self {
            address,
            hardware,
            authority,
            state: State::Waiting,
            transmits: false,
            usable: false,
            wake: None,
            defended: None,
            unprobed: false,
        }
    }

    /// Whether the address may be used.
    #[must_use]
    pub fn is_usable(&self) -> bool {
        self.usable
    }

    /// Whether the detector has ended: its probe found a conflict, or the
    /// address was given up.
    #[must_use]
    pub fn has_ended(&self) -> bool {
        self.state == State::Ended
    }

    /// What `input` at `now` asks, `random` drawing the probes' times.
    pub fn step(
        &mut self,
        now: Duration,
        input: Input,
        random: &mut dyn Randomness,
    ) -> Vec<Output> {
        let mut out = Vec::new();
        if self.state == State::Ended {
            return out;
        }
        match input {
            Input::Started { transmits } => {
                self.transmits = transmits;
                match self.authority {
                    Authority::Authoritative | Authority::Confirmed => self.used(now, &mut out),
                    Authority::Manual if !transmits => {
                        self.unprobed = true;
                        self.used(now, &mut out);
                    }
                    Authority::Learnt | Authority::Manual => self.probe_soon(now, random, &mut out),
                }
            }
            Input::Transmits(transmits) => {
                let regained = transmits && !self.transmits;
                self.transmits = transmits;
                if !transmits {
                    if matches!(self.state, State::Probing(_)) {
                        self.state = State::Waiting;
                        self.wake = None;
                    }
                } else if regained {
                    match self.state {
                        State::Waiting => self.probe_soon(now, random, &mut out),
                        // A manual address used while the link could not
                        // send is probed once it can.
                        State::Held if self.unprobed => self.probe_soon(now, random, &mut out),
                        _ => self.announce(now, &mut out),
                    }
                }
            }
            Input::Heard(packet) => self.heard(now, packet, &mut out),
            Input::Woken => {
                if self.wake.is_some_and(|wake| now >= wake) {
                    self.wake = None;
                    self.woken(now, random, &mut out);
                }
            }
        }
        out
    }

    /// The first probe, within [`FIRST_PROBE`] at random -- where the link
    /// can send; otherwise waiting until it can.
    fn probe_soon(&mut self, now: Duration, random: &mut dyn Randomness, out: &mut Vec<Output>) {
        if !self.transmits {
            self.state = State::Waiting;
            return;
        }
        let probe = Probe::begun(self.address, self.hardware, now, random);
        self.state = State::Probing(probe);
        self.wake_at(probe.wake(), out);
    }

    /// The address used, and announced where the link can send.
    fn used(&mut self, now: Duration, out: &mut Vec<Output>) {
        if !self.usable {
            self.usable = true;
            out.push(Output::Usable);
        }
        self.state = State::Held;
        if self.transmits {
            self.announce(now, out);
        }
    }

    /// The first of the announcements.
    fn announce(&mut self, now: Duration, out: &mut Vec<Output>) {
        out.push(Output::Send(Packet::announcement(
            self.hardware.0,
            self.address,
        )));
        self.state = State::Announcing;
        self.wake_at(now + self.authority.announce_interval(), out);
    }

    /// The time asked to be woken at came.
    fn woken(&mut self, now: Duration, random: &mut dyn Randomness, out: &mut Vec<Output>) {
        match self.state {
            State::Probing(mut probe) => match probe.woken(now, random) {
                Probed::Send(packet, wake) => {
                    out.push(Output::Send(packet));
                    self.state = State::Probing(probe);
                    self.wake_at(wake, out);
                }
                Probed::Unanswered => {
                    self.unprobed = false;
                    self.used(now, out);
                }
            },
            State::Announcing => {
                out.push(Output::Send(Packet::announcement(
                    self.hardware.0,
                    self.address,
                )));
                self.state = State::Held;
            }
            // Woken where nothing is pending: a wake asked before a change.
            State::Waiting | State::Held | State::Ended => {}
        }
    }

    /// `packet` heard: a conflict where another card claims the address, or
    /// probes for it while this one does.
    fn heard(&mut self, now: Duration, packet: Packet, out: &mut Vec<Output>) {
        let by = match self.state {
            State::Probing(probe) => probe.claimant(&packet),
            State::Waiting | State::Announcing | State::Held | State::Ended => {
                (packet.sender_hardware != self.hardware.0 && packet.sender_address == self.address)
                    .then_some(HardwareAddress(packet.sender_hardware))
            }
        };
        let Some(by) = by else {
            return;
        };
        if !self.usable || matches!(self.state, State::Probing(_)) {
            // A conflict while probing (section 2.1.1): this card's probe
            // ends, and a manual address used meanwhile is given up.
            out.push(Output::Conflict { by });
            if self.usable {
                out.push(Output::GiveUp);
            }
            self.ended();
            return;
        }
        let recent = self
            .defended
            .is_some_and(|defended| now < defended + DEFEND_INTERVAL);
        match self.authority {
            // Within ten seconds of its last defence, an authoritative
            // address is neither defended nor given up (section 2.4(c)),
            // and the conflict is said all the same.
            Authority::Authoritative if recent => out.push(Output::Conflict { by }),
            Authority::Manual => {
                out.push(Output::Conflict { by });
                out.push(Output::GiveUp);
                self.ended();
            }
            Authority::Learnt | Authority::Confirmed if recent => {
                out.push(Output::Conflict { by });
                out.push(Output::GiveUp);
                self.ended();
            }
            Authority::Authoritative | Authority::Learnt | Authority::Confirmed => {
                self.defend(now, by, out);
            }
        }
    }

    /// The address defended once against `by` (section 2.4(b) and (c)).
    fn defend(&mut self, now: Duration, by: HardwareAddress, out: &mut Vec<Output>) {
        self.defended = Some(now);
        out.push(Output::Conflict { by });
        out.push(Output::Send(Packet::announcement(
            self.hardware.0,
            self.address,
        )));
    }

    /// The detector ended, nothing pending.
    fn ended(&mut self) {
        self.state = State::Ended;
        self.usable = false;
        self.wake = None;
    }

    /// Woken at `at`.
    fn wake_at(&mut self, at: Duration, out: &mut Vec<Output>) {
        self.wake = Some(at);
        out.push(Output::Wake(at));
    }
}

/// A time between `least` and `most`, at random.
pub(crate) fn between(least: Duration, most: Duration, random: &mut dyn Randomness) -> Duration {
    let mut bytes = [0u8; 4];
    random.fill(&mut bytes);
    let share = u32::from_be_bytes(bytes);
    let span = most.saturating_sub(least);
    least + span.mul_f64(f64::from(share) / f64::from(u32::MAX))
}
