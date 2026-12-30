// SPDX-License-Identifier: Apache-2.0

//! Follows `quinn-proto`: `src/connection/ack_frequency.rs`; each test renamed
//! for what it verifies.
//!
//! The tests of the ACK delay asked of the peer: never below the peer's
//! `min_ack_delay`, even where that lies above the round trip; and of the
//! `ACK_FREQUENCY` frames the peer sends: an old one ignored, one asking a
//! delay below the timer's granularity refused, and one asking 2^14
//! milliseconds or more refused too, a test of atomos's own.

use crate::connection::ack_frequency::AckFrequencyState;
use crate::connection::spaces::PacketSpace;
use crate::frame::AckFrequency;
use crate::transport_parameters::TransportParameters;
use crate::{
    AckFrequencyConfig, Duration, Instant, Side, TIMER_GRANULARITY, TransportErrorCode, VarInt,
};

/// The peer's transport parameters with a `min_ack_delay` of 100 ms and a
/// `max_ack_delay` of `max_ack_delay_millis`, as read from the wire.
fn peer_parameters(max_ack_delay_millis: u32) -> TransportParameters {
    let params = TransportParameters {
        min_ack_delay: Some(100_000u32.into()),
        max_ack_delay: max_ack_delay_millis.into(),
        ..TransportParameters::default()
    };
    let mut encoded = Vec::new();
    params.write(&mut encoded);
    TransportParameters::read(Side::Client, &mut encoded.as_slice())
        .expect("the parameters pass the reader's checks")
}

/// Verifies: REQ-QUIC-6. Technique: boundary. Oracle: specification.
///
/// The delay asked is below the round trip, but never below the peer's
/// `min_ack_delay`: with a round trip of 5 ms and a `min_ack_delay` of
/// 100 ms, 100 ms.
#[test]
fn the_requested_ack_delay_rises_to_the_peers_minimum_when_that_exceeds_the_round_trip_time() {
    let params = peer_parameters(100);
    let state = AckFrequencyState::new(Duration::from_millis(100));
    let delay = state.candidate_max_ack_delay(
        Duration::from_millis(5),
        &AckFrequencyConfig::default(),
        &params,
    );
    assert_eq!(delay, Duration::from_millis(100));
}

/// Verifies: REQ-QUIC-6. Technique: boundary. Oracle: specification.
///
/// The same holds where the peer's `max_ack_delay` is larger still.
#[test]
fn the_requested_ack_delay_rises_to_the_peers_minimum_even_when_its_maximum_is_larger() {
    let params = peer_parameters(200);
    let state = AckFrequencyState::new(Duration::from_millis(100));
    let delay = state.candidate_max_ack_delay(
        Duration::from_millis(5),
        &AckFrequencyConfig::default(),
        &params,
    );
    assert_eq!(delay, Duration::from_millis(100));
}

/// An `ACK_FREQUENCY` frame of `sequence` asking a delay of `micros`
/// microseconds, with the thresholds of RFC 9000: an acknowledgement after
/// every second ack-eliciting packet, and at once for one out of order.
fn ack_frequency_frame(sequence: u32, micros: u32) -> AckFrequency {
    AckFrequency {
        sequence: VarInt::from_u32(sequence),
        ack_eliciting_threshold: VarInt::from_u32(1),
        request_max_ack_delay: VarInt::from_u32(micros),
        reordering_threshold: VarInt::from_u32(1),
    }
}

/// Verifies: REQ-QUIC-6. Technique: state-transition. Oracle: specification.
///
/// A frame of a sequence number no higher than the last one taken is
/// reordered or repeated, and changes nothing (draft-ietf-quic-ack-frequency
/// section 4).
#[test]
fn an_ack_frequency_frame_older_than_the_last_is_ignored() {
    let mut state = AckFrequencyState::new(Duration::from_millis(25));
    let mut pending_acks = PacketSpace::new(Instant::now()).pending_acks;
    assert_eq!(
        state.ack_frequency_received(&ack_frequency_frame(2, 10_000), &mut pending_acks),
        Ok(true)
    );
    assert_eq!(state.max_ack_delay, Duration::from_millis(10));
    for sequence in [1, 2] {
        assert_eq!(
            state.ack_frequency_received(&ack_frequency_frame(sequence, 40_000), &mut pending_acks),
            Ok(false),
            "sequence {sequence}"
        );
    }
    assert_eq!(state.max_ack_delay, Duration::from_millis(10));
}

/// Verifies: REQ-QUIC-1, REQ-QUIC-6. Technique: boundary. Oracle: specification.
///
/// A delay asked below the timer's granularity, this end's `min_ack_delay`,
/// is a `PROTOCOL_VIOLATION` (draft-ietf-quic-ack-frequency section 4); at
/// the granularity it is taken.
#[test]
fn an_ack_delay_asked_below_the_timer_granularity_is_a_protocol_violation() {
    let granularity =
        u32::try_from(TIMER_GRANULARITY.as_micros()).expect("the granularity is a millisecond");
    let mut state = AckFrequencyState::new(Duration::from_millis(25));
    let mut pending_acks = PacketSpace::new(Instant::now()).pending_acks;
    assert_eq!(
        state
            .ack_frequency_received(&ack_frequency_frame(0, granularity - 1), &mut pending_acks)
            .map_err(|error| error.code),
        Err(TransportErrorCode::PROTOCOL_VIOLATION)
    );
    assert_eq!(state.max_ack_delay, Duration::from_millis(25));
    assert_eq!(
        state.ack_frequency_received(&ack_frequency_frame(1, granularity), &mut pending_acks),
        Ok(true)
    );
    assert_eq!(state.max_ack_delay, TIMER_GRANULARITY);
}

/// Verifies: REQ-QUIC-18. Technique: boundary. Oracle: specification.
///
/// A delay asked of 2^14 milliseconds or more is a `PROTOCOL_VIOLATION`
/// (draft-ietf-quic-ack-frequency-14 section 4); the frame counts it in
/// microseconds, so 16,384,000 is the first refused, and the microsecond
/// below it is taken.
#[test]
fn an_ack_delay_asked_of_two_to_the_fourteen_milliseconds_or_more_is_a_protocol_violation() {
    let mut state = AckFrequencyState::new(Duration::from_millis(25));
    let mut pending_acks = PacketSpace::new(Instant::now()).pending_acks;
    assert_eq!(
        state.ack_frequency_received(&ack_frequency_frame(0, 16_383_999), &mut pending_acks),
        Ok(true)
    );
    assert_eq!(state.max_ack_delay.as_micros(), 16_383_999);
    assert_eq!(
        state
            .ack_frequency_received(&ack_frequency_frame(1, 16_384_000), &mut pending_acks)
            .map_err(|error| error.code),
        Err(TransportErrorCode::PROTOCOL_VIOLATION)
    );
    assert_eq!(state.max_ack_delay.as_micros(), 16_383_999);
}
