// SPDX-License-Identifier: Apache-2.0
//
// From quinn-proto 0.11.19 (src/connection/mod.rs, loss detection), under the
// MIT licence or the Apache License 2.0; its notice is in this crate's
// ATTRIBUTION.md. Adopted and changed for atomos as decision 0382 records.

//! Loss detection and the congestion controller's input (RFC 9002): what
//! an acknowledgement settles, the packets it declares lost by the packet
//! and the time thresholds, persistent congestion, ECN's counts, and the
//! probe timeout and its timer.

use std::{cmp, mem};

use super::{
    Connection,
    spaces::{PacketSpace, SentPacket},
    timer::Timer,
};
use crate::{
    Duration, Instant, TIMER_GRANULARITY, TransportError,
    congestion::{Acked, Event, Lost, LostProbe},
    frame,
    packet::SpaceId,
    range_set::ArrayRangeSet,
};

/// What loss detection declared lost on the current path, for its
/// congestion controller.
#[derive(Debug, Default)]
struct Losses {
    /// The packets lost that were in flight on the path.
    lost: Vec<Lost>,
    /// The MTU probe lost that was in flight on the path.
    lost_probe: Option<LostProbe>,
    /// Whether they show persistent congestion (RFC 9002 section 7.6).
    persistent_congestion: bool,
}

impl Connection {
    /// Takes the acknowledgement `ack` the peer sent in `space`: the
    /// packets it newly names are settled, the round-trip time sampled,
    /// losses detected and the ECN counts checked (RFC 9002 sections 5,
    /// 6 and 7).
    ///
    /// # Errors
    ///
    /// `PROTOCOL_VIOLATION` where `ack` names a packet never sent or one
    /// whose number was skipped (RFC 9000 section 13.1).
    pub(super) fn on_ack_received(
        &mut self,
        now: Instant,
        space: SpaceId,
        ack: &frame::Ack,
    ) -> Result<(), TransportError> {
        if ack.largest >= self.spaces[space].next_packet_number {
            return Err(TransportError::PROTOCOL_VIOLATION("unsent packet acked"));
        }
        let new_largest = {
            let space = &mut self.spaces[space];
            if space
                .largest_acked_packet
                .is_none_or(|largest| ack.largest > largest)
            {
                space.largest_acked_packet = Some(ack.largest);
                if let Some(info) = space.sent_packets.get(&ack.largest) {
                    // This should always succeed, but a misbehaving peer might ACK a packet we
                    // haven't sent. At worst, that will result in us spuriously reducing the
                    // congestion window.
                    space.largest_acked_packet_sent = info.time_sent;
                }
                true
            } else {
                false
            }
        };

        // Avoid DoS from unreasonably huge ack ranges by filtering out just the new acks.
        let mut newly_acked = ArrayRangeSet::new();
        for range in ack {
            self.packet_number_filter.check_ack(space, range.clone())?;
            for (&number, _) in self.spaces[space].sent_packets.range(range) {
                newly_acked.insert_one(number);
            }
        }

        if newly_acked.is_empty() {
            return Ok(());
        }

        // Each was found among the sent packets just above.
        let settled = Self::taken(&mut self.spaces[space], newly_acked.elts());
        let prior_in_flight = self.path.in_flight.bytes;
        // The connection's one list of what an acknowledgement settled,
        // kept between acknowledgements so that none allocates it anew.
        let mut acked = mem::take(&mut self.congestion_acked);
        acked.clear();
        let mut ack_eliciting_acked = false;
        for (packet, info) in settled {
            if let Some(acked) = info.largest_acked {
                // Assume ACKs for all packets below the largest acknowledged in `packet` have
                // been received. This can cause the peer to spuriously retransmit if some of
                // our earlier ACKs were lost, but allows for simpler state tracking. See
                // discussion at
                // https://www.rfc-editor.org/rfc/rfc9000.html#name-limiting-ranges-by-tracking
                self.spaces[space].pending_acks.subtract_below(acked);
            }
            ack_eliciting_acked |= info.ack_eliciting;

            // Notify MTU discovery that a packet was acked, because it might be an MTU probe
            let mtu_updated = self.path.mtud.on_acked(space, packet, info.size);
            if mtu_updated {
                self.path
                    .congestion
                    .on_mtu_update(self.path.mtud.current_mtu());
            }

            // Notify ack frequency that a packet was acked, because it might contain an ACK_FREQUENCY frame
            self.ack_frequency.on_acked(packet);

            acked.extend(self.on_packet_acked(now, space, packet, info));
        }

        if new_largest && ack_eliciting_acked {
            let ack_delay = if space == SpaceId::Data {
                cmp::min(
                    self.ack_frequency.peer_max_ack_delay,
                    Duration::from_micros(ack.delay << self.peer_params.ack_delay_exponent.0),
                )
            } else {
                Duration::ZERO
            };
            let rtt = now.saturating_duration_since(self.spaces[space].largest_acked_packet_sent);
            self.path.rtt.update(ack_delay, rtt);
            if self.path.first_packet_after_rtt_sample.is_none() {
                self.path.first_packet_after_rtt_sample =
                    Some((space, self.spaces[space].next_packet_number));
            }
        }

        // Must be called before crypto/pto_count are clobbered
        let losses = self.detect_lost_packets(now, space, true);

        if self.peer_completed_address_validation() {
            self.pto_count = 0;
        }

        // Explicit congestion notification
        let mut ecn_marked = None;
        if self.path.sending_ecn {
            if let Some(ecn) = ack.ecn {
                // We only examine ECN counters from ACKs that we are certain we received in transmit
                // order, allowing us to compute an increase in ECN counts to compare against the number
                // of newly acked packets that remains well-defined in the presence of arbitrary packet
                // reordering.
                if new_largest {
                    let sent = self.spaces[space].largest_acked_packet_sent;
                    ecn_marked = self.process_ecn(space, newly_acked.len() as u64, ecn, sent);
                }
            } else {
                // We always start out sending ECN, so any ack that doesn't acknowledge it disables it.
                self.path.sending_ecn = false;
            }
        }

        self.on_congestion_event(now, prior_in_flight, &acked, &losses, ecn_marked);
        self.congestion_acked = acked;
        self.set_loss_detection_timer(now);
        Ok(())
    }

    /// Tells the path's congestion controller what an acknowledgement or a
    /// loss timeout settled, `prior_in_flight` bytes in flight before it,
    /// with the delivery rate it measured (RFC 9002 appendix A.7).
    fn on_congestion_event(
        &mut self,
        now: Instant,
        prior_in_flight: u64,
        acked: &[Acked],
        losses: &Losses,
        ecn_marked: Option<Instant>,
    ) {
        let sample = self.path.delivery.sample(self.path.rtt.min());
        let event = Event {
            now,
            acked,
            lost: &losses.lost,
            lost_probe: losses.lost_probe,
            persistent_congestion: losses.persistent_congestion,
            ecn_marked,
            app_limited: self.app_limited,
            window_limited: self.window_limited,
            prior_in_flight,
            in_flight: self.path.in_flight.bytes,
            sample,
            rtt: &self.path.rtt,
        };
        self.path.congestion.on_congestion_event(&event);
    }

    /// Process a new ECN block from an in-order ACK: when the packet of
    /// the largest number it names, sent at `largest_sent_time`, met
    /// congestion by the counts, that time.
    fn process_ecn(
        &mut self,
        space: SpaceId,
        newly_acked: u64,
        ecn: frame::EcnCounts,
        largest_sent_time: Instant,
    ) -> Option<Instant> {
        match self.spaces[space].detect_ecn(newly_acked, ecn) {
            Err(_) => {
                // The peer's counts contradict what was sent: ECN is not
                // used on this path (RFC 9000 section 13.4.2.1).
                self.path.sending_ecn = false;
                // Wipe out the existing value because it might be garbage and could interfere with
                // future attempts to use ECN on new paths.
                self.spaces[space].ecn_feedback = frame::EcnCounts::ZERO;
                None
            }
            Ok(false) => None,
            Ok(true) => {
                self.stats.path.congestion_events += 1;
                Some(largest_sent_time)
            }
        }
    }

    /// Settles the sent packet `number` of `space`, `info`, as
    /// acknowledged at `now`: out of the bytes in flight, into the path's
    /// delivery count, its stream frames and resets delivered; answers what
    /// the congestion controller is to be told of it -- a packet in flight
    /// on this path, never one of a path before, whose acknowledgements
    /// say nothing of this one's. The delivery is counted at `now`: only
    /// an acknowledgement the peer sent settles a packet here, never one
    /// inferred.
    pub(super) fn on_packet_acked(
        &mut self,
        now: Instant,
        space: SpaceId,
        number: u64,
        info: SentPacket,
    ) -> Option<Acked> {
        self.remove_in_flight(&info);
        let acked = self.path.mark_of(&info).map(|mark| {
            self.path
                .delivery
                .on_acked(now, mark, info.time_sent, info.size);
            Acked {
                space,
                number,
                time_sent: info.time_sent,
                size: info.size,
            }
        });

        // Update state for confirmed delivery of frames
        if let Some(retransmits) = info.retransmits.get() {
            for (id, _) in &retransmits.reset_stream {
                self.streams.reset_acked(*id);
            }
        }

        for frame in info.stream_frames {
            self.streams.received_ack_of(frame);
        }
        acked
    }

    /// Acts on the loss detection timer: declares lost what the time
    /// threshold has passed, or else sends probes (RFC 9002 section 6.2).
    pub(super) fn on_loss_detection_timeout(&mut self, now: Instant) {
        if let Some((_, space)) = self.loss_time_and_space() {
            // Time threshold loss Detection
            let prior_in_flight = self.path.in_flight.bytes;
            let losses = self.detect_lost_packets(now, space, false);
            self.on_congestion_event(now, prior_in_flight, &[], &losses, None);
            self.set_loss_detection_timer(now);
            return;
        }

        let (_, space) = self.pto_time_and_space(now);

        let count = if self.path.in_flight.ack_eliciting == 0 {
            // A PTO when we're not expecting any ACKs must be due to handshake anti-amplification
            // deadlock preventions
            debug_assert!(!self.peer_completed_address_validation());
            1
        } else {
            // Conventional loss probe
            2
        };
        self.spaces[space].loss_probes = self.spaces[space].loss_probes.saturating_add(count);
        self.pto_count = self.pto_count.saturating_add(1);
        self.set_loss_detection_timer(now);
    }

    /// Declares lost the packets of `space` sent before its largest
    /// acknowledged one by the packet or the time threshold and sends their
    /// frames again; answers what the congestion controller is to be told,
    /// persistent congestion included (RFC 9002 sections 6.1 and 7.6).
    fn detect_lost_packets(&mut self, now: Instant, space_id: SpaceId, due_to_ack: bool) -> Losses {
        let mut lost_packets = Vec::<u64>::new();
        let mut lost_mtu_probe = None;
        let in_flight_mtu_probe = self.path.mtud.in_flight_mtu_probe();
        let rtt = self.path.rtt.conservative();
        let loss_delay = cmp::max(rtt.mul_f32(self.config.time_threshold), TIMER_GRANULARITY);

        // Nothing is lost before the peer acknowledged something: an
        // acknowledgement sets its largest before this is called, and a loss
        // time is set only after one; the range below is empty without.
        let largest_acked_packet = self.spaces[space_id].largest_acked_packet.unwrap_or(0);
        let packet_threshold = u64::from(self.config.packet_threshold);
        let mut size_of_lost_packets = 0u64;
        let mut losses = Losses::default();

        // InPersistentCongestion: Determine if all packets in the time period before the newest
        // lost packet, including the edges, are marked lost. PTO computation must always
        // include max ACK delay, i.e. operate as if in Data space (see RFC9001 §7.6.1).
        let congestion_period =
            self.pto(SpaceId::Data) * self.config.persistent_congestion_threshold;
        let mut persistent_congestion_start: Option<Instant> = None;
        let mut prev_packet = None;
        let mut in_persistent_congestion = false;

        let space = &mut self.spaces[space_id];
        space.loss_time = None;

        for (&packet, info) in space.sent_packets.range(0..largest_acked_packet) {
            if prev_packet != Some(packet.wrapping_sub(1)) {
                // An intervening packet was acknowledged
                persistent_congestion_start = None;
            }

            // Packets sent before now - loss_delay are deemed lost.
            // However, we avoid this subtraction as it can panic and there's no
            // saturating equivalent of this substraction operation with a Duration.
            let packet_too_old = now.saturating_duration_since(info.time_sent) >= loss_delay;
            if packet_too_old || largest_acked_packet >= packet + packet_threshold {
                if Some(packet) == in_flight_mtu_probe {
                    // Lost MTU probes are not included in `lost_packets`, because they should not
                    // trigger a congestion control response
                    lost_mtu_probe = in_flight_mtu_probe;
                } else {
                    lost_packets.push(packet);
                    size_of_lost_packets += u64::from(info.size);
                    if info.ack_eliciting && due_to_ack {
                        match persistent_congestion_start {
                            // Two ACK-eliciting packets lost more than congestion_period apart, with no
                            // ACKed packets in between
                            Some(start)
                                if info.time_sent.saturating_duration_since(start)
                                    > congestion_period =>
                            {
                                in_persistent_congestion = true;
                            }
                            // Persistent congestion must start after the first RTT sample
                            None if self
                                .path
                                .first_packet_after_rtt_sample
                                .is_some_and(|first| first < (space_id, packet)) =>
                            {
                                persistent_congestion_start = Some(info.time_sent);
                            }
                            _ => {}
                        }
                    }
                }
            } else {
                let next_loss_time = info.time_sent + loss_delay;
                space.loss_time = Some(space.loss_time.map_or(next_loss_time, |earliest| {
                    cmp::min(earliest, next_loss_time)
                }));
                persistent_congestion_start = None;
            }

            prev_packet = Some(packet);
        }

        // OnPacketsLost
        if !lost_packets.is_empty() {
            self.stats.path.lost_packets += lost_packets.len() as u64;
            self.stats.path.lost_bytes += size_of_lost_packets;

            // Each was found in the sent packets just above.
            let lost = Self::taken(&mut self.spaces[space_id], lost_packets.iter().copied());
            for (packet, info) in lost {
                self.remove_in_flight(&info);
                // A congestion response follows the loss of what was in
                // flight on this path; an acknowledgement alone, or a
                // packet of a path before, makes none.
                if let Some(mark) = self.path.mark_of(&info) {
                    losses.lost.push(Lost {
                        space: space_id,
                        number: packet,
                        time_sent: info.time_sent,
                        size: info.size,
                        at_send: self.path.delivery.on_lost(info.size, mark),
                    });
                }
                for frame in info.stream_frames {
                    self.streams.retransmit(frame);
                }
                self.spaces[space_id].pending |= info.retransmits;
                self.path.mtud.on_non_probe_lost(packet, info.size);
            }

            if self.path.mtud.black_hole_detected(now) {
                self.stats.path.black_holes_detected += 1;
                self.path
                    .congestion
                    .on_mtu_update(self.path.mtud.current_mtu());
                self.datagrams().drop_oversized();
            }

            if !losses.lost.is_empty() {
                self.stats.path.congestion_events += 1;
                losses.persistent_congestion = in_persistent_congestion;
            }
        }

        losses.lost_probe = lost_mtu_probe.and_then(|packet| self.settle_lost_probe(packet));
        losses
    }

    /// Settles the MTU probe `packet` loss detection declared lost: it was
    /// kept out of the packets lost, so it is still among those sent. It
    /// leaves the flight with no congestion response and counts among no
    /// losses of the delivery estimator (RFC 8899 section 4.4); answers it
    /// where it was in flight on this path, for the controller to hear
    /// that it left.
    fn settle_lost_probe(&mut self, packet: u64) -> Option<LostProbe> {
        let info = self.spaces[SpaceId::Data].take(packet)?;
        self.remove_in_flight(&info);
        self.path.mtud.on_probe_lost();
        self.stats.path.lost_plpmtud_probes += 1;
        self.path.mark_of(&info).map(|_| LostProbe {
            number: packet,
            size: info.size,
        })
    }

    /// The earliest time a packet of some space is declared lost by the
    /// time threshold, and that space.
    fn loss_time_and_space(&self) -> Option<(Instant, SpaceId)> {
        SpaceId::iter()
            .filter_map(|id| Some((self.spaces[id].loss_time?, id)))
            .min_by_key(|&(time, _)| time)
    }

    /// The earliest probe timeout and its space: the probe timeout backed
    /// off by the probes already sent, from the last ack-eliciting packet
    /// of each space, 1-RTT once the handshake is complete (RFC 9002
    /// section 6.2.1). With no ack-eliciting packet in flight, a client
    /// probes in its highest handshake space all the same, so that a
    /// server held by its amplification limit hears from it (section
    /// 6.2.2.1).
    fn pto_time_and_space(&self, now: Instant) -> (Instant, SpaceId) {
        let backoff = 2u32.pow(self.pto_count.min(MAX_BACKOFF_EXPONENT));
        let duration = self.path.rtt.pto_base() * backoff;
        let anti_deadlock = match self.highest_space {
            SpaceId::Handshake => (now + duration, SpaceId::Handshake),
            SpaceId::Initial | SpaceId::Data => (now + duration, SpaceId::Initial),
        };

        if self.path.in_flight.ack_eliciting == 0 {
            debug_assert!(!self.peer_completed_address_validation());
            return anti_deadlock;
        }

        // Each ack-eliciting packet in flight is in a space that holds its
        // time (`PacketBuilder::finish_and_track`), so one is found.
        SpaceId::iter()
            .filter(|&space| self.spaces[space].has_in_flight())
            .filter_map(|space| {
                let last_ack_eliciting = self.spaces[space].time_of_last_ack_eliciting_packet?;
                let pto = if space == SpaceId::Data {
                    // RFC 9002 section 6.2.1 times no probe for this space
                    // before the handshake completes; none is needed, as
                    // the 1-RTT keys come only with its completion
                    // (`crypto::Session::write_handshake`, which waits for
                    // both secrets), so no 1-RTT packet is in flight
                    // before.
                    debug_assert!(
                        !self.is_handshaking(),
                        "1-RTT packets are in flight during the handshake"
                    );
                    // The peer's acknowledgement delay counts here alone.
                    duration + self.ack_frequency.max_ack_delay_for_pto() * backoff
                } else {
                    duration
                };
                Some((last_ack_eliciting + pto, space))
            })
            .min_by_key(|&(pto, _)| pto)
            .unwrap_or(anti_deadlock)
    }

    /// Whether the peer surely validated this end's address: always for a
    /// server; for a client once a Handshake or 1-RTT packet of it was
    /// acknowledged or the handshake confirmed (RFC 9002 section 6.2.2.1).
    fn peer_completed_address_validation(&self) -> bool {
        if self.side.is_server() || self.state.is_closed() {
            return true;
        }
        // The server is guaranteed to have validated our address if any of our handshake or 1-RTT
        // packets are acknowledged or we've seen HANDSHAKE_DONE and discarded handshake keys.
        self.spaces[SpaceId::Handshake]
            .largest_acked_packet
            .is_some()
            || self.spaces[SpaceId::Data].largest_acked_packet.is_some()
            || (self.spaces[SpaceId::Data].crypto.is_some()
                && self.spaces[SpaceId::Handshake].crypto.is_none())
    }

    /// Sets the loss detection timer: to the earliest time threshold where
    /// one runs, else to the probe timeout, else not at all (RFC 9002
    /// section 6.2.2).
    pub(super) fn set_loss_detection_timer(&mut self, now: Instant) {
        if self.state.is_closed() {
            // No loss detection takes place on closed connections, and `close_common` already
            // stopped time timer. Ensure we don't restart it inadvertently, e.g. in response to a
            // reordered packet being handled by state-insensitive code.
            return;
        }

        if let Some((loss_time, _)) = self.loss_time_and_space() {
            // Time threshold loss detection.
            self.timers.set(Timer::LossDetection, loss_time);
            return;
        }

        if self.path.anti_amplification_blocked(1) {
            // We wouldn't be able to send anything, so don't bother.
            self.timers.stop(Timer::LossDetection);
            return;
        }

        if self.path.in_flight.ack_eliciting == 0 && self.peer_completed_address_validation() {
            // There is nothing to detect lost, so no timer is set. However, the client needs to arm
            // the timer if the server might be blocked by the anti-amplification limit.
            self.timers.stop(Timer::LossDetection);
            return;
        }

        let (timeout, _) = self.pto_time_and_space(now);
        self.timers.set(Timer::LossDetection, timeout);
    }

    /// Probe Timeout of `space`: the peer's maximum acknowledgement delay
    /// counts in the 1-RTT space alone (RFC 9002 section 6.2.1).
    pub(super) fn pto(&self, space: SpaceId) -> Duration {
        let max_ack_delay = match space {
            SpaceId::Initial | SpaceId::Handshake => Duration::ZERO,
            SpaceId::Data => self.ack_frequency.max_ack_delay_for_pto(),
        };
        self.path.rtt.pto_base() + max_ack_delay
    }

    /// The sent packets of `space` numbered `numbers`, taken out of it with
    /// their numbers; a number not among them is passed over.
    pub(super) fn taken(
        space: &mut PacketSpace,
        numbers: impl Iterator<Item = u64>,
    ) -> Vec<(u64, SentPacket)> {
        numbers
            .filter_map(|number| Some((number, space.take(number)?)))
            .collect()
    }

    /// Update counters to account for a packet becoming acknowledged, lost, or abandoned
    pub(super) fn remove_in_flight(&mut self, packet: &SentPacket) {
        // Visit known paths from newest to oldest to find the one `packet` was sent on
        for path in [&mut self.path]
            .into_iter()
            .chain(self.prev_path.as_mut().map(|(_, data)| data))
        {
            if path.remove_in_flight(packet) {
                return;
            }
        }
    }
}

/// The most the probe timeout is backed off by, a power of two: it keeps
/// the timeout from overflowing, and bounds it in extreme circumstances.
const MAX_BACKOFF_EXPONENT: u32 = 16;
