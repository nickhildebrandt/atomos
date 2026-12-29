// SPDX-License-Identifier: Apache-2.0
//
// From quinn-proto 0.11.19 (src/congestion.rs), under the MIT licence or the
// Apache License 2.0; its notice is in this crate's ATTRIBUTION.md. Adopted
// and changed for atomos as decision 0382 records. atomos's own: each packet
// sent told, the one congestion event per acknowledgement or loss timeout,
// its delivery-rate sample (`delivery`), and the pacing a controller sets
// (05-quicbbr).

//! Congestion control (RFC 9002 section 7): the interface every controller
//! answers through, the delivery-rate sample it is given, and the one
//! controller a connection runs, CUBIC (RFC 9438). BBR version 1 is not
//! among them (05-quicbbr).
//!
//! The interface gives what a model-based controller -- BBR's versions 2
//! and 3 -- reads besides what a loss-based one does: each packet sent with
//! the bytes in flight before it, the acknowledged and the lost packets of
//! one acknowledgement together, the state of the path when each lost
//! packet left, a delivery-rate sample, and whether the window or the
//! application held the sender back.
//!
//! **The BBR draft.** Where this module and those below it cite "the BBR
//! draft" by a section, they mean the one revision followed:
//! draft-ietf-ccwg-bbr-07 (2 November 2026), whose delivery-rate sampling
//! (section 4.1) `delivery` is checked against. Roadmap M4.299 looks for
//! each newer revision, reads it against the code and follows it until
//! BBR is an RFC; this line changes then, and every section cited with
//! it.

pub(crate) mod cubic;
pub(crate) mod delivery;

use std::num::NonZeroU64;
use std::sync::Arc;

use crate::Instant;
use crate::connection::RttEstimator;
use crate::packet::SpaceId;
use delivery::{RateSample, SendState};

pub(crate) use cubic::CubicConfig;

/// The interface of a congestion controller: told of each packet sent and
/// of what each acknowledgement and each loss settled, it answers how many
/// bytes may be in flight and how fast they may leave.
pub(crate) trait Controller: Send + Sync {
    /// A packet that counts towards congestion control was sent: one in
    /// flight, ack-eliciting or padded (RFC 9002 section 2).
    ///
    /// CUBIC needs nothing here; BBR notes here when the sender resumes
    /// after an idle spell (the BBR draft, section 5.2.2, `OnTransmit`).
    #[expect(
        unused_variables,
        reason = "the default ignores what a controller may count by"
    )]
    fn on_packet_sent(&mut self, now: Instant, sent: &Sent) {}

    /// What one acknowledgement or one expiry of the loss timer settled.
    ///
    /// For an acknowledgement, the connection calls this once per ACK
    /// frame, after the round-trip time took the frame's sample and loss
    /// detection ran over it, so that the acknowledged and the lost packets
    /// of one frame arrive together, as RFC 9002 appendix A.7 has them.
    fn on_congestion_event(&mut self, event: &Event<'_>);

    /// The path's known MTU has changed.
    fn on_mtu_update(&mut self, new_mtu: u16);

    /// The number of ack-eliciting bytes that may be in flight.
    fn window(&self) -> u64;

    /// How fast the path's packets may leave, and in what bursts, for a
    /// path of the round-trip time `rtt`; `None` where they are not paced.
    fn pacing(&self, rtt: &RttEstimator) -> Option<Pacing>;

    /// A copy of the controller, its state included.
    fn clone_box(&self) -> Box<dyn Controller>;
}

/// What builds a fresh controller for each path.
pub(crate) trait ControllerFactory {
    /// A fresh controller, at `now`, for a path of `current_mtu`.
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller>;
}

/// A packet sent that counts towards congestion control.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct Sent {
    /// Its packet number space: a number is unique in its space alone.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by atomos's BBR, roadmap M4.294's step 3; fails, and goes, once read"
        )
    )]
    pub(crate) space: SpaceId,
    /// Its number in its space.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by atomos's BBR, roadmap M4.294's step 3; fails, and goes, once read"
        )
    )]
    pub(crate) number: u64,
    /// Its bytes, QUIC's framing included but neither UDP's nor IP's.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by atomos's BBR, roadmap M4.294's step 3; fails, and goes, once read"
        )
    )]
    pub(crate) size: u16,
    /// The bytes in flight on the path before it.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by atomos's BBR, roadmap M4.294's step 3; fails, and goes, once read"
        )
    )]
    pub(crate) prior_in_flight: u64,
    /// Whether the sender was waiting for the application's data when it
    /// left (`delivery`'s application-limited phase).
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by atomos's BBR, roadmap M4.294's step 3; fails, and goes, once read"
        )
    )]
    pub(crate) app_limited: bool,
}

/// What one acknowledgement or one expiry of the loss timer settled on a
/// path: the controller's input of RFC 9002 appendix A.7's
/// `OnAckReceived`, its `OnPacketsLost` and `OnPacketsAcked` together.
///
/// Each packet in flight on the path leaves it by one event -- the
/// packets in flight before it are those after it and those it
/// settled -- but for the packets of a space whose keys are discarded,
/// which leave without one (RFC 9002 section 6.4). A controller built
/// anew on a path whose packets are still in flight -- the path reset by
/// `Connection::path_changed` -- hears those packets settled without
/// having heard them sent.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Event<'a> {
    /// When the acknowledgement arrived or the timer expired.
    pub(crate) now: Instant,
    /// The packets newly acknowledged that were in flight on this path, in
    /// ascending order of their numbers; none where the timer expired.
    pub(crate) acked: &'a [Acked],
    /// The packets newly declared lost that were in flight on this path, in
    /// ascending order of their numbers.
    pub(crate) lost: &'a [Lost],
    /// The MTU probe newly declared lost that was in flight on this path:
    /// out of flight with no congestion response, as RFC 8899 section 4.4
    /// has it -- a probe is lost for its size as readily as for
    /// congestion; counted in no delivery-rate sample's losses either.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by atomos's BBR, roadmap M4.294's step 3; fails, and goes, once read"
        )
    )]
    pub(crate) lost_probe: Option<LostProbe>,
    /// Whether every ack-eliciting packet sent within the persistent
    /// congestion period that ends with the latest of `lost` was lost (RFC
    /// 9002 section 7.6).
    pub(crate) persistent_congestion: bool,
    /// When the largest packet the acknowledgement names was sent, where
    /// its ECN counts show a new congestion mark (RFC 9002 section 7.1);
    /// `None` otherwise.
    pub(crate) ecn_marked: Option<Instant>,
    /// Whether the sender was waiting for the application's data, not for
    /// the window or the pacer, when it last stopped sending.
    pub(crate) app_limited: bool,
    /// Whether the window held the sender back when it last stopped
    /// sending: BBR raises its bound on the bytes in flight only where the
    /// window, not the application, limited what was sent.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by atomos's BBR, roadmap M4.294's step 3; fails, and goes, once read"
        )
    )]
    pub(crate) window_limited: bool,
    /// The bytes in flight on this path before the event settled anything.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by atomos's BBR, roadmap M4.294's step 3; fails, and goes, once read"
        )
    )]
    pub(crate) prior_in_flight: u64,
    /// The bytes in flight on this path after it.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by atomos's BBR, roadmap M4.294's step 3; fails, and goes, once read"
        )
    )]
    pub(crate) in_flight: u64,
    /// What the acknowledgement delivered, where it acknowledged a packet
    /// of this path.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by atomos's BBR, roadmap M4.294's step 3; fails, and goes, once read"
        )
    )]
    pub(crate) sample: Option<RateSample>,
    /// The path's round-trip time, the event's sample taken.
    pub(crate) rtt: &'a RttEstimator,
}

impl Event<'_> {
    /// When the latest of the lost packets was sent, where one was lost.
    pub(crate) fn latest_lost_sent(&self) -> Option<Instant> {
        self.lost.iter().map(|lost| lost.time_sent).max()
    }
}

/// A packet an acknowledgement newly named.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct Acked {
    /// Its packet number space.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by atomos's BBR, roadmap M4.294's step 3; fails, and goes, once read"
        )
    )]
    pub(crate) space: SpaceId,
    /// Its number in its space.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by atomos's BBR, roadmap M4.294's step 3; fails, and goes, once read"
        )
    )]
    pub(crate) number: u64,
    /// When it was sent.
    pub(crate) time_sent: Instant,
    /// Its bytes, QUIC's framing included but neither UDP's nor IP's.
    pub(crate) size: u16,
}

/// A packet loss detection declared lost.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct Lost {
    /// Its packet number space.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by atomos's BBR, roadmap M4.294's step 3; fails, and goes, once read"
        )
    )]
    pub(crate) space: SpaceId,
    /// Its number in its space.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by atomos's BBR, roadmap M4.294's step 3; fails, and goes, once read"
        )
    )]
    pub(crate) number: u64,
    /// When it was sent.
    pub(crate) time_sent: Instant,
    /// Its bytes, QUIC's framing included but neither UDP's nor IP's.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by atomos's BBR, roadmap M4.294's step 3; fails, and goes, once read"
        )
    )]
    pub(crate) size: u16,
    /// The path as it was when the packet left, and what was lost since:
    /// what BBR's loss response bounds the bytes in flight by
    /// (the BBR draft, section 5.5.10.2, `HandleLostPacket`).
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by atomos's BBR, roadmap M4.294's step 3; fails, and goes, once read"
        )
    )]
    pub(crate) at_send: SendState,
}

/// An MTU probe loss detection declared lost (RFC 8899 section 4.4): of
/// the Data space, as every probe is.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct LostProbe {
    /// Its number in the Data space.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by atomos's BBR, roadmap M4.294's step 3; fails, and goes, once read"
        )
    )]
    pub(crate) number: u64,
    /// Its bytes, QUIC's framing included but neither UDP's nor IP's.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by atomos's BBR, roadmap M4.294's step 3; fails, and goes, once read"
        )
    )]
    pub(crate) size: u16,
}

/// How a controller paces a path's packets (RFC 9002 section 7.7): at most
/// `rate` bytes a second, leaving in bursts of at most `quantum` bytes.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct Pacing {
    /// The bytes a second, never none: a controller that sends nothing says
    /// so by its window.
    pub(crate) rate: NonZeroU64,
    /// The bytes that may leave in one burst.
    pub(crate) quantum: u64,
}

/// The maximum datagram size RFC 9002 section 7.2 counts the initial window
/// in, before the path's MTU is known.
const BASE_DATAGRAM_SIZE: u64 = 1200;

/// Nanoseconds in a second, the unit rates are counted against.
pub(crate) const NANOS_PER_SECOND: u128 = 1_000_000_000;

#[cfg(test)]
mod tests;
