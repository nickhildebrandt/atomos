// SPDX-License-Identifier: Apache-2.0
//
// From quinn-proto 0.11.19 (src/connection/paths.rs), under the MIT licence
// or the Apache License 2.0; its notice is in this crate's ATTRIBUTION.md.
// Adopted and changed for atomos as decision 0382 records.

//! A network path of a connection and what is measured on it: the
//! round-trip time estimate (RFC 9002 section 5), the congestion
//! controller, the pacer, path MTU discovery, the bytes in flight, the
//! anti-amplification limit's counts, and the path's validation by
//! challenge and response (RFC 9000 sections 8 and 9).

use std::{cmp, net::SocketAddr};

use super::{
    mtud::MtuDiscovery,
    pacing::Pacer,
    spaces::{PacketSpace, SentPacket},
};
use crate::{
    Duration, Instant, TIMER_GRANULARITY, TransportConfig,
    congestion::{self, delivery},
    packet::SpaceId,
};

/// Description of a particular network path
pub(super) struct PathData {
    pub(super) remote: SocketAddr,
    pub(super) rtt: RttEstimator,
    /// Whether we're enabling ECN on outgoing packets
    pub(super) sending_ecn: bool,
    /// Congestion controller state
    pub(super) congestion: Box<dyn congestion::Controller>,
    /// Pacing state
    pub(super) pacing: Pacer,
    /// The delivery rate's estimator, which marks each packet sent on the
    /// path that counts towards congestion control.
    pub(super) delivery: delivery::Estimator,
    /// The token of the `PATH_CHALLENGE` the path is being validated by,
    /// until its response came.
    pub(super) challenge: Option<u64>,
    /// Whether a packet of the challenge alone is still owed.
    pub(super) challenge_pending: bool,
    /// Whether we're certain the peer can both send and receive on this address
    ///
    /// Initially equal to `use_stateless_retry` for servers, and becomes false again on every
    /// migration. Always true for clients.
    pub(super) validated: bool,
    /// Total size of all UDP datagrams sent on this path
    pub(super) total_sent: u64,
    /// Total size of all UDP datagrams received on this path
    pub(super) total_recvd: u64,
    /// The state of the MTU discovery process
    pub(super) mtud: MtuDiscovery,
    /// Packet number of the first packet sent after an RTT sample was collected on this path
    ///
    /// Used in persistent congestion determination.
    pub(super) first_packet_after_rtt_sample: Option<(SpaceId, u64)>,
    /// What was sent on the path and is neither acknowledged nor lost.
    pub(super) in_flight: InFlight,
    /// Number of the first packet sent on this path
    ///
    /// Used to determine whether a packet was sent on an earlier path. Insufficient to determine if
    /// a packet was sent on a later path.
    first_packet: Option<u64>,

    /// Tag uniquely identifying a path in a connection
    generation: u64,
}

impl PathData {
    /// A new path to `remote`, its estimates and controllers as the
    /// configuration starts them, unvalidated, MTU discovery on where
    /// `allow_mtud` and the configuration say so.
    pub(super) fn new(
        remote: SocketAddr,
        allow_mtud: bool,
        peer_max_udp_payload_size: Option<u16>,
        generation: u64,
        now: Instant,
        config: &TransportConfig,
    ) -> Self {
        let congestion = config
            .congestion_controller_factory
            .clone()
            .build(now, config.get_initial_mtu());
        let rtt = RttEstimator::new(config.initial_rtt);
        Self {
            remote,
            rtt,
            sending_ecn: true,
            pacing: Pacer::new(congestion.pacing(&rtt), now),
            delivery: delivery::Estimator::new(now),
            congestion,
            challenge: None,
            challenge_pending: false,
            validated: false,
            total_sent: 0,
            total_recvd: 0,
            mtud: config
                .mtu_discovery_config
                .as_ref()
                .filter(|_| allow_mtud)
                .map_or(
                    MtuDiscovery::disabled(config.get_initial_mtu(), config.min_mtu),
                    |mtud_config| {
                        MtuDiscovery::new(
                            config.get_initial_mtu(),
                            config.min_mtu,
                            peer_max_udp_payload_size,
                            mtud_config.clone(),
                        )
                    },
                ),
            first_packet_after_rtt_sample: None,
            in_flight: InFlight::new(),
            first_packet: None,
            generation,
        }
    }

    /// A new path to `remote` that keeps the round-trip time, congestion
    /// state and MTU of the path `prev`: a NAT rebinding moves only the
    /// port (RFC 9000 section 9.4).
    pub(super) fn from_previous(
        remote: SocketAddr,
        prev: &Self,
        generation: u64,
        now: Instant,
    ) -> Self {
        let congestion = prev.congestion.clone_box();
        Self {
            remote,
            rtt: prev.rtt,
            pacing: Pacer::new(congestion.pacing(&prev.rtt), now),
            // The packets sent on the previous path are no longer this
            // one's: its delivery is measured from its own.
            delivery: delivery::Estimator::new(now),
            sending_ecn: true,
            congestion,
            challenge: None,
            challenge_pending: false,
            validated: false,
            total_sent: 0,
            total_recvd: 0,
            mtud: prev.mtud.clone(),
            first_packet_after_rtt_sample: prev.first_packet_after_rtt_sample,
            in_flight: InFlight::new(),
            first_packet: None,
            generation,
        }
    }

    /// Resets RTT, congestion control, pacing and MTU states.
    ///
    /// This is useful when it is known the underlying path has changed, and
    /// on a client that takes a Retry (RFC 9002 section 6.3). The delivery
    /// estimator goes on: the packets still in flight are this path's --
    /// unlike a new path's, of [`Self::from_previous`], which never settles
    /// the previous one's -- and carry its marks, which count from its
    /// totals and its clock, so a new estimator would measure them against
    /// another's. The samples of the round the reset falls in may mix the
    /// path before with the one after, as any round over a change of
    /// route does; before a Retry the estimator has counted nothing, as no
    /// acknowledgement came.
    pub(super) fn reset(&mut self, now: Instant, config: &TransportConfig) {
        self.rtt = RttEstimator::new(config.initial_rtt);
        self.congestion = config
            .congestion_controller_factory
            .clone()
            .build(now, config.get_initial_mtu());
        self.mtud.reset(config.get_initial_mtu(), config.min_mtu);
        self.pacing = Pacer::new(self.congestion.pacing(&self.rtt), now);
    }

    /// Indicates whether we're a server that hasn't validated the peer's address and hasn't
    /// received enough data from the peer to permit sending `bytes_to_send` additional bytes
    pub(super) fn anti_amplification_blocked(&self, bytes_to_send: u64) -> bool {
        !self.validated && self.total_recvd * 3 < self.total_sent + bytes_to_send
    }

    /// Returns the path's current MTU
    pub(super) fn current_mtu(&self) -> u16 {
        self.mtud.current_mtu()
    }

    /// Account for transmission of `packet` with number `number` in `space`,
    /// of `space_id`: a packet that counts towards congestion control is
    /// told to the controller and carries the delivery estimator's mark.
    pub(super) fn sent(
        &mut self,
        space_id: SpaceId,
        number: u64,
        mut packet: SentPacket,
        space: &mut PacketSpace,
    ) {
        if packet.size != 0 {
            self.congestion.on_packet_sent(
                packet.time_sent,
                &congestion::Sent {
                    space: space_id,
                    number,
                    size: packet.size,
                    prior_in_flight: self.in_flight.bytes,
                    app_limited: self.delivery.app_limited(),
                },
            );
            packet.delivery = Some(self.delivery.on_sent(
                packet.time_sent,
                self.in_flight.bytes,
                packet.size,
            ));
        }
        self.in_flight.insert(&packet);
        if self.first_packet.is_none() {
            self.first_packet = Some(number);
        }
        if let Some(forgotten) = space.sent(number, packet) {
            self.remove_in_flight(&forgotten);
        }
    }

    /// The delivery estimator's mark of `packet`, where it counts towards
    /// this path's congestion control: in flight, and sent on this path,
    /// not on one before.
    pub(super) fn mark_of(&self, packet: &SentPacket) -> Option<delivery::Mark> {
        packet
            .delivery
            .filter(|_| packet.path_generation == self.generation)
    }

    /// Remove `packet` from this path's congestion control counters, or return
    /// `false` if it was sent on another path.
    pub(super) fn remove_in_flight(&mut self, packet: &SentPacket) -> bool {
        if packet.path_generation != self.generation {
            return false;
        }
        self.in_flight.remove(packet);
        true
    }

    /// The tag of this path among the connection's, which each packet
    /// sent on it carries.
    pub(super) fn generation(&self) -> u64 {
        self.generation
    }
}

/// RTT estimation for a particular network path
#[derive(Debug, Clone, Copy)]
pub struct RttEstimator {
    /// The most recent RTT measurement made when receiving an ack for a previously unacked packet
    latest: Duration,
    /// The smoothed RTT of the connection, computed as described in RFC6298
    smoothed: Option<Duration>,
    /// The RTT variance, computed as described in RFC6298
    variance: Duration,
    /// The minimum RTT seen in the connection, ignoring ack delay.
    min: Duration,
}

impl RttEstimator {
    /// An estimator with no sample yet, starting from `initial_rtt`
    /// (RFC 9002 section 5.3).
    pub(crate) fn new(initial_rtt: Duration) -> Self {
        Self {
            latest: initial_rtt,
            smoothed: None,
            variance: initial_rtt / 2,
            min: initial_rtt,
        }
    }

    /// The current best RTT estimation.
    #[must_use]
    pub fn get(&self) -> Duration {
        self.smoothed.unwrap_or(self.latest)
    }

    /// Conservative estimate of RTT
    ///
    /// Takes the maximum of smoothed and latest RTT, as recommended
    /// in 6.1.2 of the recovery spec (draft 29).
    #[must_use]
    pub fn conservative(&self) -> Duration {
        self.get().max(self.latest)
    }

    /// Minimum RTT registered so far for this estimator.
    #[must_use]
    pub fn min(&self) -> Duration {
        self.min
    }

    /// The probe timeout without the peer's acknowledgement delay: the
    /// smoothed RTT and four variances, at least the timer's granularity
    /// (RFC 9002 section 6.2.1).
    pub(crate) fn pto_base(&self) -> Duration {
        self.get() + cmp::max(4 * self.variance, TIMER_GRANULARITY)
    }

    /// Takes the sample `rtt`, of which the peer said it delayed its
    /// acknowledgement by `ack_delay` (RFC 9002 section 5.3).
    pub(crate) fn update(&mut self, ack_delay: Duration, rtt: Duration) {
        self.latest = rtt;
        // min_rtt ignores ack delay.
        self.min = cmp::min(self.min, self.latest);
        // Based on RFC6298.
        if let Some(smoothed) = self.smoothed {
            // The peer's delay is taken off where what is left is no less
            // than the minimum RTT.
            let adjusted_rtt = match self.latest.checked_sub(ack_delay) {
                Some(adjusted) if adjusted >= self.min => adjusted,
                _ => self.latest,
            };
            let variance_sample = smoothed.abs_diff(adjusted_rtt);
            self.variance = (3 * self.variance + variance_sample) / 4;
            self.smoothed = Some((7 * smoothed + adjusted_rtt) / 8);
        } else {
            self.smoothed = Some(self.latest);
            self.variance = self.latest / 2;
            self.min = self.latest;
        }
    }
}

/// The `PATH_RESPONSE` frames owed, each to the address its challenge
/// came from (RFC 9000 section 8.2.2).
#[derive(Default)]
pub(crate) struct PathResponses {
    pending: Vec<PathResponse>,
}

impl PathResponses {
    /// Owes a response with `token` to `remote`, whose challenge came in
    /// packet `packet`: one per address, the latest challenge's, and at
    /// most sixteen addresses.
    pub(crate) fn push(&mut self, packet: u64, token: u64, remote: SocketAddr) {
        /// Arbitrary permissive limit to prevent abuse
        const MAX_PATH_RESPONSES: usize = 16;
        let response = PathResponse {
            packet,
            token,
            remote,
        };
        let existing = self
            .pending
            .iter_mut()
            .find(|pending| pending.remote == remote);
        if let Some(existing) = existing {
            // Update a queued response
            if existing.packet <= packet {
                *existing = response;
            }
            return;
        }
        // Beyond the limit a challenge goes unanswered. We don't expect to ever hit this with
        // well-behaved peers, so we don't bother dropping older challenges.
        if self.pending.len() < MAX_PATH_RESPONSES {
            self.pending.push(response);
        }
    }

    /// The last response owed, with its address, where that is not
    /// `remote`, the path's: it goes in a datagram of its own.
    pub(crate) fn pop_off_path(&mut self, remote: SocketAddr) -> Option<(u64, SocketAddr)> {
        let response = *self.pending.last()?;
        if response.remote == remote {
            // We don't bother searching further because we expect that the on-path response will
            // get drained in the immediate future by a call to `pop_on_path`
            return None;
        }
        self.pending.pop();
        Some((response.token, response.remote))
    }

    /// The token of the last response owed, where it is owed to `remote`,
    /// the path's.
    pub(crate) fn pop_on_path(&mut self, remote: SocketAddr) -> Option<u64> {
        let response = *self.pending.last()?;
        if response.remote != remote {
            // We don't bother searching further because we expect that the off-path response will
            // get drained in the immediate future by a call to `pop_off_path`
            return None;
        }
        self.pending.pop();
        Some(response.token)
    }

    /// Whether no response is owed.
    pub(crate) fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }
}

/// One `PATH_RESPONSE` owed.
#[derive(Clone, Copy)]
struct PathResponse {
    /// The packet number the corresponding `PATH_CHALLENGE` was received in
    packet: u64,
    /// The challenge's token, which the response echoes.
    token: u64,
    /// The address the corresponding `PATH_CHALLENGE` was received from
    remote: SocketAddr,
}

/// Summary statistics of packets that have been sent on a particular path, but which have not yet
/// been acked or deemed lost
pub(super) struct InFlight {
    /// Sum of the sizes of all sent packets considered "in flight" by congestion control
    ///
    /// The size does not include IP or UDP overhead. Packets only containing ACK frames do not
    /// count towards this to ensure congestion control does not impede congestion feedback.
    pub(super) bytes: u64,
    /// Number of packets in flight containing frames other than ACK and PADDING
    ///
    /// This can be 0 even when bytes is not 0 because PADDING frames cause a packet to be
    /// considered "in flight" by congestion control. However, if this is nonzero, bytes will always
    /// also be nonzero.
    pub(super) ack_eliciting: u64,
}

impl InFlight {
    fn new() -> Self {
        Self {
            bytes: 0,
            ack_eliciting: 0,
        }
    }

    fn insert(&mut self, packet: &SentPacket) {
        self.bytes += u64::from(packet.size);
        self.ack_eliciting += u64::from(packet.ack_eliciting);
    }

    /// Update counters to account for a packet becoming acknowledged, lost, or abandoned
    fn remove(&mut self, packet: &SentPacket) {
        self.bytes -= u64::from(packet.size);
        self.ack_eliciting -= u64::from(packet.ack_eliciting);
    }
}

#[cfg(test)]
mod tests;
