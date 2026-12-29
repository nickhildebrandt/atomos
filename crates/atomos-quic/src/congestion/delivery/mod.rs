// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The delivery rate of a path, sampled at every acknowledgement: the bytes
//! that reached the peer over the time they took, as BBR's model of the
//! path is built from it: the BBR draft's section 4.1, "Delivery Rate
//! Samples" (its revision named in [`super`]), its `OnPacketSent`
//! (4.1.2.2), `UpdateRateSample` and `GenerateRateSample` (4.1.2.3) and
//! `MarkConnectionAppLimited` (4.1.2.4), as Linux's
//! `net/ipv4/tcp_rate.c` has them.
//!
//! Each packet that counts towards congestion control carries, from the
//! moment it is sent, a [`Mark`]: the bytes delivered so far and when, the
//! start of the flight it was sent in, whether the sender was then waiting
//! for the application, the bytes in flight with it and the bytes lost so
//! far. When the packet is acknowledged, the newest packet of the
//! acknowledgement gives the sample: the bytes delivered since it was sent,
//! over the longer of the time its flight took to send and the time its
//! acknowledgements took to come back -- the longer, so that neither a
//! burst sent at once nor acknowledgements arriving compressed shows a rate
//! above what the path delivered. Where the receiver delays its
//! acknowledgements, a rate can still exceed the path's for a sample, as
//! the draft says; BBR's filters take the maximum over rounds, and a
//! sample above the path's is followed by those that are not.

use super::NANOS_PER_SECOND;
use crate::{Duration, Instant};

/// What the estimator noted of a packet when it was sent, its times in
/// nanoseconds of the estimator's clock, so that the record of every packet
/// in flight stays small.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct Mark {
    /// The bytes delivered on the path when the packet was sent.
    delivered: u64,
    /// When the delivery last counted in `delivered` was noted.
    delivered_time: u64,
    /// When the first packet of the flight this one belongs to was sent.
    first_sent_time: u64,
    /// Whether the sender was waiting for the application's data.
    app_limited: bool,
    /// The bytes in flight once the packet was sent, it included.
    in_flight: u64,
    /// The bytes lost on the path when the packet was sent.
    lost: u64,
}

/// What one acknowledgement delivered on a path, measured from the newest
/// packet it named (the BBR draft's `RS`, section 4.1.2.1.3).
#[derive(Debug, Clone, Copy)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct RateSample {
    /// The bytes delivered since the newest acknowledged packet was sent.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by atomos's BBR, roadmap M4.294's step 3; fails, and goes, once read"
        )
    )]
    pub(crate) delivered: u64,
    /// The path's state when the newest acknowledged packet was sent: a
    /// round of BBR's ends where its `delivered` is at least the delivered
    /// count the round began at.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by atomos's BBR, roadmap M4.294's step 3; fails, and goes, once read"
        )
    )]
    pub(crate) at_send: SendState,
    /// The rate the bytes were delivered at, where the interval gives one.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by atomos's BBR, roadmap M4.294's step 3; fails, and goes, once read"
        )
    )]
    pub(crate) rate: Option<Rate>,
}

/// A delivery rate: bytes over the time they took.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct Rate {
    /// The bytes a second, the delivered bytes over the interval.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by atomos's BBR, roadmap M4.294's step 3; fails, and goes, once read"
        )
    )]
    pub(crate) bytes_per_second: u64,
    /// The time the bytes took: the longer of the newest packet's flight's
    /// sending and of its acknowledgements' arrival.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by atomos's BBR, roadmap M4.294's step 3; fails, and goes, once read"
        )
    )]
    pub(crate) interval: Duration,
}

/// A path's state when a packet left, as an acknowledgement or a loss of
/// it reports it.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct SendState {
    /// The bytes delivered on the path when it was sent.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by atomos's BBR, roadmap M4.294's step 3; fails, and goes, once read"
        )
    )]
    pub(crate) delivered: u64,
    /// The bytes in flight once it was sent, it included.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by atomos's BBR, roadmap M4.294's step 3; fails, and goes, once read"
        )
    )]
    pub(crate) in_flight: u64,
    /// The bytes declared lost since it was sent, those of the event that
    /// reports it included.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by atomos's BBR, roadmap M4.294's step 3; fails, and goes, once read"
        )
    )]
    pub(crate) lost: u64,
    /// Whether it was sent while the sender waited for the application: a
    /// rate it gives says what the application offered, a lower bound of
    /// what the path holds.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by atomos's BBR, roadmap M4.294's step 3; fails, and goes, once read"
        )
    )]
    pub(crate) app_limited: bool,
}

/// The newest packet an acknowledgement named so far.
#[derive(Debug, Clone, Copy)]
struct Newest {
    /// What the estimator noted of it when it was sent.
    mark: Mark,
    /// When it was sent, on the estimator's clock.
    time_sent: u64,
}

/// The estimator of a path: the bytes delivered and lost on it, and what
/// the acknowledgement being taken found.
#[derive(Debug, Clone)]
pub(crate) struct Estimator {
    /// The start of the estimator's clock: its times are the nanoseconds
    /// since.
    epoch: Instant,
    /// The bytes acknowledged on the path, in total.
    delivered: u64,
    /// When `delivered` last grew, or the path's flight began after it lay
    /// empty.
    delivered_time: u64,
    /// When the newest packet acknowledged was sent: the start of the
    /// flight the packets sent after it belong to.
    first_sent_time: u64,
    /// Where the sender waits for the application: the delivered count
    /// beyond which the packets sent now are acknowledged, the end of the
    /// application-limited phase.
    app_limited_until: Option<u64>,
    /// The bytes declared lost on the path, in total.
    lost: u64,
    /// The newest packet the acknowledgement being taken named.
    newest: Option<Newest>,
}

impl Estimator {
    /// An estimator for a path begun at `now`, nothing delivered.
    pub(crate) fn new(now: Instant) -> Self {
        Self {
            epoch: now,
            delivered: 0,
            delivered_time: 0,
            first_sent_time: 0,
            app_limited_until: None,
            lost: 0,
            newest: None,
        }
    }

    /// Whether the sender waits for the application: the packets it sends
    /// now are application-limited.
    pub(crate) fn app_limited(&self) -> bool {
        self.app_limited_until.is_some()
    }

    /// Notes a packet of `size` bytes sent at `now` with `in_flight` bytes
    /// in flight before it; answers the mark it carries.
    ///
    /// A packet sent onto an empty path begins a flight: its delivery time
    /// and its flight's start are now, so that the time the path lay idle
    /// counts in no sample.
    pub(crate) fn on_sent(&mut self, now: Instant, in_flight: u64, size: u16) -> Mark {
        if in_flight == 0 {
            let now = self.clock(now);
            self.first_sent_time = now;
            self.delivered_time = now;
        }
        Mark {
            delivered: self.delivered,
            delivered_time: self.delivered_time,
            first_sent_time: self.first_sent_time,
            app_limited: self.app_limited_until.is_some(),
            in_flight: in_flight.saturating_add(u64::from(size)),
            lost: self.lost,
        }
    }

    /// Notes that the sender has nothing to send though the window and the
    /// pacer would let it, with `in_flight` bytes in flight: the samples of
    /// the packets sent from now until those in flight are delivered are
    /// application-limited.
    pub(crate) fn on_app_limited(&mut self, in_flight: u64) {
        let until = self.delivered.saturating_add(in_flight).max(1);
        self.app_limited_until = Some(until);
    }

    /// Notes the acknowledgement at `now` of the packet of `size` bytes sent
    /// at `time_sent` with `mark`.
    pub(crate) fn on_acked(&mut self, now: Instant, mark: Mark, time_sent: Instant, size: u16) {
        self.delivered = self.delivered.saturating_add(u64::from(size));
        self.delivered_time = self.clock(now);
        let time_sent = self.clock(time_sent);

        // Packets are sent in the order of their times and taken in the
        // order of their numbers; of those sent at one time -- a batch of
        // segmentation offload -- the newest is the last taken.
        if self
            .newest
            .is_none_or(|newest| time_sent >= newest.time_sent)
        {
            self.newest = Some(Newest { mark, time_sent });
            self.first_sent_time = time_sent;
        }
    }

    /// `time` on the estimator's clock: the nanoseconds since its epoch, a
    /// time before it the epoch itself.
    fn clock(&self, time: Instant) -> u64 {
        let nanos = time.saturating_duration_since(self.epoch).as_nanos();
        u64::try_from(nanos).unwrap_or(u64::MAX)
    }

    /// Notes the loss of a packet of `size` bytes sent with `mark`;
    /// answers the path's state when it left.
    pub(crate) fn on_lost(&mut self, size: u16, mark: Mark) -> SendState {
        self.lost = self.lost.saturating_add(u64::from(size));
        self.state_at(mark)
    }

    /// The path's state when the packet of `mark` left, the bytes lost
    /// since counted now.
    fn state_at(&self, mark: Mark) -> SendState {
        SendState {
            delivered: mark.delivered,
            in_flight: mark.in_flight,
            // Both counts only grow: the path's now is no less than when
            // the packet left.
            lost: self.lost - mark.lost,
            app_limited: mark.app_limited,
        }
    }

    /// What the acknowledgement just taken delivered, where it named a
    /// packet of this path; the estimator is ready for the next.
    ///
    /// Its rate is none where the interval is nought, or shorter than
    /// `min_rtt`: no packet is acknowledged sooner than a round trip after
    /// it was sent, so such an interval shows acknowledgements compressed
    /// on their way, and a rate above the path's.
    pub(crate) fn sample(&mut self, min_rtt: Duration) -> Option<RateSample> {
        if self
            .app_limited_until
            .is_some_and(|until| self.delivered > until)
        {
            self.app_limited_until = None;
        }

        let Newest { mark, time_sent } = self.newest.take()?;
        let send_elapsed = time_sent.saturating_sub(mark.first_sent_time);
        let ack_elapsed = self.delivered_time.saturating_sub(mark.delivered_time);
        let interval = Duration::from_nanos(send_elapsed.max(ack_elapsed));
        // Both counts only grow: the path's now is no less than when the
        // packet left.
        let delivered = self.delivered - mark.delivered;
        let rate = (!interval.is_zero() && interval >= min_rtt).then(|| Rate {
            bytes_per_second: u64::try_from(
                u128::from(delivered) * NANOS_PER_SECOND / interval.as_nanos(),
            )
            .unwrap_or(u64::MAX),
            interval,
        });
        Some(RateSample {
            delivered,
            at_send: self.state_at(mark),
            rate,
        })
    }
}

#[cfg(test)]
mod tests;
