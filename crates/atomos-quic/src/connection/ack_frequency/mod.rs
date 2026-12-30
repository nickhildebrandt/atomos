// SPDX-License-Identifier: Apache-2.0

//! Follows `quinn-proto`: `src/connection/ack_frequency.rs`; the sequence
//! number saturating at `VarInt::MAX` in place of an assertion.
//!
//! The acknowledgement frequency extension (draft-ietf-quic-ack-frequency):
//! the ACK delay this end asks of the peer in `ACK_FREQUENCY` frames, and the
//! one the peer asks of this end.

use crate::connection::spaces::PendingAcks;
use crate::frame::AckFrequency;
use crate::transport_parameters::TransportParameters;
use crate::{AckFrequencyConfig, Duration, TIMER_GRANULARITY, TransportError, VarInt};

/// A connection's state of the acknowledgement frequency extension, both
/// ways.
pub(super) struct AckFrequencyState {
    // Sending ACK_FREQUENCY frames.
    in_flight_ack_frequency_frame: Option<(u64, Duration)>,
    next_outgoing_sequence_number: VarInt,
    pub(super) peer_max_ack_delay: Duration,

    // Receiving ACK_FREQUENCY frames.
    last_ack_frequency_frame: Option<u64>,
    pub(super) max_ack_delay: Duration,
}

impl AckFrequencyState {
    /// The state before any `ACK_FREQUENCY` frame, both ways at
    /// `default_max_ack_delay`.
    pub(super) fn new(default_max_ack_delay: Duration) -> Self {
        Self {
            in_flight_ack_frequency_frame: None,
            next_outgoing_sequence_number: VarInt(0),
            peer_max_ack_delay: default_max_ack_delay,

            last_ack_frequency_frame: None,
            max_ack_delay: default_max_ack_delay,
        }
    }

    /// The `max_ack_delay` to ask of the peer in an `ACK_FREQUENCY` frame.
    pub(super) fn candidate_max_ack_delay(
        &self,
        rtt: Duration,
        config: &AckFrequencyConfig,
        peer_params: &TransportParameters,
    ) -> Duration {
        let min_ack_delay =
            Duration::from_micros(peer_params.min_ack_delay.map_or(0, VarInt::into_inner));

        // The peer's max_ack_delay, where the configuration sets none.
        let candidate = config.max_ack_delay.unwrap_or(self.peer_max_ack_delay);

        // At least the peer's min_ack_delay...
        Ord::max(
            // ...and below the RTT, itself taken as at least
            // MIN_AUTOMATIC_ACK_DELAY.
            Ord::min(candidate, Ord::max(rtt, MIN_AUTOMATIC_ACK_DELAY)),
            min_ack_delay,
        )
    }

    /// The `max_ack_delay` the probe timeout counts with: the largest of the
    /// peer's current one and the one asked in a frame not acknowledged
    /// yet, which the peer may already use.
    pub(super) fn max_ack_delay_for_pto(&self) -> Duration {
        // At most one ACK_FREQUENCY frame is in flight.
        if let Some((_, max_ack_delay)) = self.in_flight_ack_frequency_frame {
            self.peer_max_ack_delay.max(max_ack_delay)
        } else {
            self.peer_max_ack_delay
        }
    }

    /// The sequence number of the next `ACK_FREQUENCY` frame.
    pub(super) fn next_sequence_number(&mut self) -> VarInt {
        let sequence = self.next_outgoing_sequence_number;
        // No connection sends 2^62 frames; were it to, the number would
        // stay at the largest a varint holds rather than wrap.
        self.next_outgoing_sequence_number =
            VarInt::from_u64(sequence.into_inner() + 1).unwrap_or(VarInt::MAX);
        sequence
    }

    /// Whether to send an `ACK_FREQUENCY` frame: always at the start, and
    /// later where the delay to ask differs from the one asked last by more
    /// than [`MAX_RTT_ERROR`].
    pub(super) fn should_send_ack_frequency(
        &self,
        rtt: Duration,
        config: &AckFrequencyConfig,
        peer_params: &TransportParameters,
    ) -> bool {
        if self.next_outgoing_sequence_number.into_inner() == 0 {
            return true;
        }
        let current = self
            .in_flight_ack_frequency_frame
            .map_or(self.peer_max_ack_delay, |(_, pending)| pending);
        let desired = self.candidate_max_ack_delay(rtt, config, peer_params);
        let error = (desired.as_secs_f32() / current.as_secs_f32()) - 1.0;
        error.abs() > MAX_RTT_ERROR
    }

    /// A packet `pn` that carries an `ACK_FREQUENCY` frame asking
    /// `requested_max_ack_delay` was sent.
    pub(super) fn ack_frequency_sent(&mut self, pn: u64, requested_max_ack_delay: Duration) {
        self.in_flight_ack_frequency_frame = Some((pn, requested_max_ack_delay));
    }

    /// The packet `pn` was acknowledged: where it carried the `ACK_FREQUENCY`
    /// frame in flight, the peer now uses the delay it asked.
    pub(super) fn on_acked(&mut self, pn: u64) {
        match self.in_flight_ack_frequency_frame {
            Some((number, requested_max_ack_delay)) if number == pn => {
                self.in_flight_ack_frequency_frame = None;
                self.peer_max_ack_delay = requested_max_ack_delay;
            }
            _ => {}
        }
    }

    /// Takes in an `ACK_FREQUENCY` frame the peer sent, setting this end's
    /// ACK delay and thresholds as it asks; whether it was taken, `false`
    /// for one older than the last.
    ///
    /// # Errors
    ///
    /// A `PROTOCOL_VIOLATION` where the delay asked is below the timer
    /// granularity, this end's `min_ack_delay`, or is 2^14 milliseconds or
    /// more (draft-ietf-quic-ack-frequency-14 section 4).
    pub(super) fn ack_frequency_received(
        &mut self,
        frame: &AckFrequency,
        pending_acks: &mut PendingAcks,
    ) -> Result<bool, TransportError> {
        if self
            .last_ack_frequency_frame
            .is_some_and(|highest_sequence_nr| frame.sequence.into_inner() <= highest_sequence_nr)
        {
            return Ok(false);
        }

        self.last_ack_frequency_frame = Some(frame.sequence.into_inner());

        let max_ack_delay = Duration::from_micros(frame.request_max_ack_delay.into_inner());
        if max_ack_delay < TIMER_GRANULARITY {
            return Err(TransportError::PROTOCOL_VIOLATION(
                "Requested Max Ack Delay in ACK_FREQUENCY frame is less than min_ack_delay",
            ));
        }
        if max_ack_delay >= MAX_ACK_DELAY_LIMIT {
            return Err(TransportError::PROTOCOL_VIOLATION(
                "Requested Max Ack Delay in ACK_FREQUENCY frame is 2^14 ms or more",
            ));
        }
        self.max_ack_delay = max_ack_delay;

        pending_acks.set_ack_frequency_params(frame);

        Ok(true)
    }
}

/// The first delay no `max_ack_delay` may be: 2^14 milliseconds (RFC 9000
/// section 18.2). An `ACK_FREQUENCY` frame carries its Requested Max Ack
/// Delay in microseconds, and one of this or more is a `PROTOCOL_VIOLATION`
/// (draft-ietf-quic-ack-frequency-14 section 4).
const MAX_ACK_DELAY_LIMIT: Duration = Duration::from_millis(1 << 14);

/// The largest relative difference between the `max_ack_delay` asked last
/// and the one wanted now before a new one is asked, where the peer has the
/// extension and the configuration sets no `max_ack_delay`.
const MAX_RTT_ERROR: f32 = 0.2;

/// The smallest `max_ack_delay` asked of the peer, where it has the
/// extension and the configuration sets none; `AckFrequencyConfig`'s
/// documentation of `max_ack_delay` says the same.
const MIN_AUTOMATIC_ACK_DELAY: Duration = Duration::from_millis(25);

#[cfg(test)]
mod tests;
