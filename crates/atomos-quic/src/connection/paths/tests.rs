// SPDX-License-Identifier: Apache-2.0
//
// After quinn-proto 0.11.19's tests of src/connection/paths.rs, under the
// MIT licence or the Apache License 2.0; its notice is in this crate's
// ATTRIBUTION.md.

//! The tests of a network path's state: what a reset of the path gives
//! back to its pacer, what a path moved to by a NAT rebinding keeps, the
//! packets it counts in flight, its round-trip estimate, and the path
//! responses owed.

mod reset {
    use std::net::SocketAddr;

    use crate::{Instant, TransportConfig, connection::paths::PathData};

    /// Verifies: REQ-QUIC-6. Technique: state-transition. Oracle: specification.
    /// A path whose pacer has spent its burst delays the next datagram;
    /// reset, the path starts over as a new one does, and its pacer lets
    /// a full datagram go at once (RFC 9002 section 7.7).
    #[test]
    fn a_reset_path_gives_its_pacer_a_whole_burst_again() {
        let now = Instant::now();
        let config = TransportConfig::default();
        let remote = SocketAddr::from(([203, 0, 113, 1], 4433));
        let mut path = PathData::new(remote, true, None, 0, now, &config);
        let mtu = path.current_mtu();

        for _ in 0..1000 {
            let pacing = path.congestion.pacing(&path.rtt);
            if path.pacing.delay(pacing, mtu.into(), now).is_some() {
                break;
            }
            path.pacing.on_transmit(mtu);
        }
        let pacing = path.congestion.pacing(&path.rtt);
        assert!(
            path.pacing.delay(pacing, mtu.into(), now).is_some(),
            "a pacer whose burst is spent delays the next datagram"
        );

        path.reset(now, &config);

        let pacing = path.congestion.pacing(&path.rtt);
        assert_eq!(
            path.pacing.delay(pacing, path.current_mtu().into(), now),
            None
        );
    }
}

/// A path's packets in flight and the paths a connection moves to.
mod packets_and_paths {
    use std::net::SocketAddr;

    use crate::connection::paths::PathData;
    use crate::connection::spaces::{PacketSpace, SentPacket, ThinRetransmits};
    use crate::frame::StreamMetaVec;
    use crate::packet::SpaceId;
    use crate::{Duration, Instant, TransportConfig};

    /// A packet of `size` bytes sent on the path of `generation`, at `now`,
    /// ack-eliciting or not.
    fn sent_on(generation: u64, size: u16, ack_eliciting: bool, now: Instant) -> SentPacket {
        SentPacket {
            path_generation: generation,
            time_sent: now,
            size,
            delivery: None,
            ack_eliciting,
            largest_acked: None,
            retransmits: ThinRetransmits::default(),
            stream_frames: StreamMetaVec::new(),
        }
    }

    /// Verifies: REQ-QUIC-14, REQ-QUIC-6. Technique: scenario. Oracle: specification.
    ///
    /// A path a NAT rebinding moved to keeps the round-trip estimate, the
    /// congestion window and the MTU of the path before (RFC 9000 section
    /// 9.4), but is not validated and has nothing in flight.
    #[test]
    fn a_path_after_a_nat_rebinding_keeps_the_estimates_of_the_one_before() {
        let now = Instant::now();
        let config = TransportConfig::default();
        let before = SocketAddr::from(([203, 0, 113, 1], 4433));
        let after = SocketAddr::from(([203, 0, 113, 1], 4434));
        let mut previous = PathData::new(before, false, None, 0, now, &config);
        previous
            .rtt
            .update(Duration::ZERO, Duration::from_millis(80));
        previous.validated = true;
        previous.in_flight.bytes = 1200;

        let path = PathData::from_previous(after, &previous, 1, now);
        assert_eq!(path.remote, after);
        assert_eq!(path.rtt.get(), Duration::from_millis(80));
        assert_eq!(path.congestion.window(), previous.congestion.window());
        assert_eq!(path.current_mtu(), previous.current_mtu());
        assert_eq!(path.generation(), 1);
        assert!(!path.validated);
        assert_eq!(path.in_flight.bytes, 0);
    }

    /// Verifies: REQ-QUIC-6. Technique: boundary. Oracle: invariant.
    ///
    /// A packet the space forgets, as its tail of non-ack-eliciting packets
    /// grows past its bound, leaves the path's bytes in flight; a packet of
    /// another path is not taken off this one's.
    #[test]
    fn the_bytes_in_flight_follow_the_packets_the_path_keeps() {
        let now = Instant::now();
        let config = TransportConfig::default();
        let remote = SocketAddr::from(([203, 0, 113, 1], 4433));
        let mut path = PathData::new(remote, false, None, 0, now, &config);
        let mut space = PacketSpace::new(now);
        path.sent(SpaceId::Data, 0, sent_on(0, 10, true, now), &mut space);
        for number in 1..=1_001 {
            path.sent(
                SpaceId::Data,
                number,
                sent_on(0, 10, false, now),
                &mut space,
            );
        }
        assert_eq!(path.in_flight.bytes, 1_002 * 10);
        path.sent(SpaceId::Data, 1_002, sent_on(0, 10, false, now), &mut space);
        assert_eq!(path.in_flight.bytes, 1_002 * 10, "one packet was forgotten");
        assert_eq!(path.in_flight.ack_eliciting, 1);

        assert!(!path.remove_in_flight(&sent_on(7, 10, true, now)));
        assert_eq!(path.in_flight.bytes, 1_002 * 10);
        assert_eq!(path.in_flight.ack_eliciting, 1);
    }

    /// Verifies: REQ-QUIC-6, REQ-QUIC-17. Technique: partition. Oracle: specification.
    ///
    /// A packet counts towards the congestion control of the path it was
    /// sent on while it is in flight: the path marks it as it takes it, and
    /// it is that path's alone -- an acknowledgement alone is not in flight,
    /// and a path after it, moved to, counts none of the packets before.
    #[test]
    fn a_packet_counts_towards_the_path_it_was_sent_on_while_in_flight() {
        let now = Instant::now();
        let config = TransportConfig::default();
        let remote = SocketAddr::from(([203, 0, 113, 1], 4433));
        let mut path = PathData::new(remote, false, None, 0, now, &config);
        let mut space = PacketSpace::new(now);
        path.sent(SpaceId::Data, 0, sent_on(0, 10, true, now), &mut space);
        path.sent(SpaceId::Data, 1, sent_on(0, 0, false, now), &mut space);

        let in_flight = space.take(0).expect("the space keeps what was sent");
        assert!(path.mark_of(&in_flight).is_some());
        let acknowledgement = space.take(1).expect("the space keeps what was sent");
        assert_eq!(path.mark_of(&acknowledgement), None);

        let moved = PathData::from_previous(remote, &path, 1, now);
        assert_eq!(moved.mark_of(&in_flight), None);
    }
}

/// The round-trip estimate.
mod round_trips {
    use crate::Duration;
    use crate::connection::paths::RttEstimator;

    /// Verifies: REQ-QUIC-6. Technique: boundary. Oracle: specification.
    ///
    /// The peer's acknowledgement delay is taken off a sample only where
    /// what is left is no less than the minimum RTT (RFC 9002 section 5.3):
    /// a sample of 120 ms with a delay of 50 ms counts as 120 ms against a
    /// minimum of 100 ms, as 70 ms would lie below it.
    #[test]
    fn an_ack_delay_that_would_bring_a_sample_below_the_minimum_is_not_taken_off() {
        let mut rtt = RttEstimator::new(Duration::from_millis(333));
        rtt.update(Duration::ZERO, Duration::from_millis(100));
        rtt.update(Duration::from_millis(50), Duration::from_millis(120));
        assert_eq!(rtt.min(), Duration::from_millis(100));
        assert_eq!(rtt.get(), Duration::from_micros(102_500));

        let mut taken_off = RttEstimator::new(Duration::from_millis(333));
        taken_off.update(Duration::ZERO, Duration::from_millis(100));
        taken_off.update(Duration::from_millis(10), Duration::from_millis(120));
        assert_eq!(taken_off.get(), Duration::from_micros(101_250));
    }
}

/// The `PATH_RESPONSE` frames owed.
mod path_responses {
    use std::net::SocketAddr;

    use crate::connection::paths::PathResponses;

    /// The address of port `port` on a documentation network.
    fn address(port: u16) -> SocketAddr {
        SocketAddr::from(([198, 51, 100, 7], port))
    }

    /// Verifies: REQ-QUIC-14. Technique: state-transition. Oracle: specification.
    ///
    /// One response is owed an address, the latest challenge's: an older
    /// challenge arriving late replaces nothing. A response leaves on the
    /// path it is owed to, on it or off it, never on the other.
    #[test]
    fn the_latest_challenge_of_an_address_is_answered_on_its_own_path() {
        let (on_path, off_path) = (address(4433), address(4434));
        let mut responses = PathResponses::default();
        responses.push(1, 10, on_path);
        responses.push(3, 30, on_path);
        responses.push(2, 20, on_path);
        assert_eq!(responses.pop_off_path(on_path), None);

        responses.push(4, 40, off_path);
        assert_eq!(responses.pop_on_path(on_path), None);
        assert_eq!(responses.pop_off_path(on_path), Some((40, off_path)));
        assert_eq!(responses.pop_on_path(on_path), Some(30));
        assert!(responses.is_empty());
    }

    /// Verifies: REQ-QUIC-14. Technique: boundary. Oracle: specification.
    ///
    /// At most sixteen addresses are owed a response; the challenge of a
    /// seventeenth goes unanswered, so that a peer cannot make the list
    /// grow.
    #[test]
    fn at_most_sixteen_addresses_are_owed_a_response() {
        let mut responses = PathResponses::default();
        for port in 0..17 {
            responses.push(u64::from(port), u64::from(port), address(port));
        }
        let mut answered = Vec::new();
        while let Some((token, _)) = responses.pop_off_path(address(9999)) {
            answered.push(token);
        }
        assert_eq!(answered, (0..16).rev().collect::<Vec<u64>>());
    }
}
