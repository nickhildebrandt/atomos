// SPDX-License-Identifier: Apache-2.0

//! Follows `quinn-proto`: `src/connection/spaces.rs`; each test renamed for
//! what it verifies, with atomos's own of the ECN validation's outcomes and
//! the sent packets' bounded tail.
//!
//! The tests of the packet number spaces: the duplicate filter's window and
//! its search for gaps, the acknowledgements owed, their delay and their
//! bound, ECN validation, the bound on the non-ack-eliciting packets kept,
//! the probes queued, the retired connection IDs queued, and the packet
//! numbers skipped against optimistic acknowledgements.

use crate::connection::StreamsState;
use crate::connection::spaces::{
    Dedup, EcnInconsistent, MAX_ACK_BLOCKS, PacketNumberFilter, PacketSpace, PendingAcks,
    Retransmits, SentPacket, ThinRetransmits, WINDOW_SIZE,
};
use crate::frame::{EcnCounts, StreamMetaVec};
use crate::packet::SpaceId;
use crate::{Duration, Instant, Side, TransportErrorCode, VarInt};

/// The duplicate filter and its window.
mod duplicates {
    use super::{Dedup, WINDOW_SIZE};

    /// Verifies: REQ-QUIC-2. Technique: state-transition. Oracle: specification.
    ///
    /// Each packet number is taken once; a repeat, in the window or at its
    /// highest, is a duplicate, and the window's bits follow every arrival.
    #[test]
    fn the_duplicate_filter_tracks_received_packet_numbers_in_its_window() {
        let mut dedup = Dedup::new();
        assert!(!dedup.insert(0));
        assert_eq!(dedup.next, 1);
        assert_eq!(dedup.window, 0b1);
        assert!(dedup.insert(0));
        assert_eq!(dedup.next, 1);
        assert_eq!(dedup.window, 0b1);
        assert!(!dedup.insert(1));
        assert_eq!(dedup.next, 2);
        assert_eq!(dedup.window, 0b11);
        assert!(!dedup.insert(2));
        assert_eq!(dedup.next, 3);
        assert_eq!(dedup.window, 0b111);
        assert!(!dedup.insert(4));
        assert_eq!(dedup.next, 5);
        assert_eq!(dedup.window, 0b11110);
        assert!(!dedup.insert(7));
        assert_eq!(dedup.next, 8);
        assert_eq!(dedup.window, 0b1111_0100);
        assert!(dedup.insert(4));
        assert!(!dedup.insert(3));
        assert_eq!(dedup.next, 8);
        assert_eq!(dedup.window, 0b1111_1100);
        assert!(!dedup.insert(6));
        assert_eq!(dedup.next, 8);
        assert_eq!(dedup.window, 0b1111_1101);
        assert!(!dedup.insert(5));
        assert_eq!(dedup.next, 8);
        assert_eq!(dedup.window, 0b1111_1111);
    }

    /// Verifies: REQ-QUIC-2. Technique: exhaustive. Oracle: specification.
    ///
    /// Over two windows' worth of numbers in order, every number is a
    /// duplicate once it has come.
    #[test]
    fn every_packet_number_is_a_duplicate_after_it_arrives() {
        let mut dedup = Dedup::new();
        for i in 0..(2 * WINDOW_SIZE) {
            assert!(!dedup.insert(i));
            for j in 0..=i {
                assert!(dedup.insert(j));
            }
        }
    }

    /// Verifies: REQ-QUIC-2. Technique: boundary. Oracle: specification.
    #[test]
    fn a_jump_ahead_moves_the_window_and_treats_old_numbers_as_duplicates() {
        let mut dedup = Dedup::new();
        dedup.insert(2 * WINDOW_SIZE);
        assert!(dedup.insert(WINDOW_SIZE));
        assert_eq!(dedup.next, 2 * WINDOW_SIZE + 1);
        assert_eq!(dedup.window, 0);
        assert!(!dedup.insert(WINDOW_SIZE + 1));
        assert_eq!(dedup.next, 2 * WINDOW_SIZE + 1);
        assert_eq!(dedup.window, 1 << (WINDOW_SIZE - 2));
    }

    /// Verifies: REQ-QUIC-2. Technique: partition. Oracle: specification.
    #[test]
    fn the_duplicate_filter_reports_whether_an_interval_has_gaps() {
        let mut dedup = Dedup::new();

        dedup.insert(0);
        assert!(!dedup.missing_in_interval(0, 0));

        dedup.insert(1);
        assert!(!dedup.missing_in_interval(0, 1));

        dedup.insert(3);
        assert!(dedup.missing_in_interval(1, 3));

        dedup.insert(4);
        assert!(!dedup.missing_in_interval(3, 4));
        assert!(dedup.missing_in_interval(0, 4));

        dedup.insert(2);
        assert!(!dedup.missing_in_interval(0, 4));
    }

    /// Verifies: REQ-QUIC-2. Technique: boundary. Oracle: specification.
    #[test]
    fn numbers_below_the_window_count_as_received_when_looking_for_gaps() {
        let mut dedup = Dedup::new();

        for i in 0..140 {
            dedup.insert(i);
        }

        // 0 and 4 lie left of the window.
        assert!(!dedup.missing_in_interval(0, 4));
        dedup.insert(160);
        assert!(!dedup.missing_in_interval(0, 4));
        assert!(!dedup.missing_in_interval(0, 140));
        assert!(dedup.missing_in_interval(0, 160));
    }

    /// Verifies: REQ-QUIC-2. Technique: partition. Oracle: specification.
    #[test]
    fn the_duplicate_filter_finds_the_smallest_missing_number_in_an_interval() {
        let mut dedup = Dedup::new();

        dedup.insert(0);
        assert_eq!(dedup.smallest_missing_in_interval(0, 0), None);

        dedup.insert(1);
        assert_eq!(dedup.smallest_missing_in_interval(0, 1), None);

        dedup.insert(5);
        dedup.insert(7);
        assert_eq!(dedup.smallest_missing_in_interval(0, 7), Some(2));
        assert_eq!(dedup.smallest_missing_in_interval(5, 7), Some(6));

        dedup.insert(2);
        assert_eq!(dedup.smallest_missing_in_interval(1, 7), Some(3));

        dedup.insert(170);
        dedup.insert(172);
        dedup.insert(300);
        assert_eq!(dedup.smallest_missing_in_interval(170, 172), None);

        dedup.insert(500);
        assert_eq!(dedup.smallest_missing_in_interval(0, 500), Some(372));
        assert_eq!(dedup.smallest_missing_in_interval(0, 373), Some(372));
        assert_eq!(dedup.smallest_missing_in_interval(0, 372), None);
    }

    /// Verifies: REQ-QUIC-1. Technique: boundary. Oracle: invariant.
    ///
    /// An interval out of order, above the highest number received, or
    /// asked of an empty filter names no gap and panics nowhere.
    #[test]
    fn intervals_outside_what_was_received_name_no_gap() {
        let empty = Dedup::new();
        assert_eq!(empty.smallest_missing_in_interval(0, 0), None);
        assert_eq!(empty.smallest_missing_in_interval(0, 10), None);

        let mut dedup = Dedup::new();
        dedup.insert(0);
        dedup.insert(5);
        assert_eq!(dedup.smallest_missing_in_interval(5, 0), None);
        assert_eq!(dedup.smallest_missing_in_interval(0, 6), None);
        assert_eq!(dedup.smallest_missing_in_interval(0, 5), Some(1));
    }
}

/// The acknowledgements a space owes.
mod acknowledgements {
    use super::{Dedup, Duration, Instant, MAX_ACK_BLOCKS, PendingAcks};

    /// Verifies: REQ-QUIC-2. Technique: boundary. Oracle: specification.
    #[test]
    fn the_first_packet_received_does_not_count_as_reordered() {
        let mut acks = PendingAcks::new();
        let mut dedup = Dedup::new();
        dedup.insert(0);
        acks.packet_received(Instant::now(), 0, true, &dedup);
        assert!(!acks.immediate_ack_required);
    }

    /// Verifies: REQ-QUIC-2. Technique: state-transition. Oracle: specification.
    #[test]
    fn an_ack_may_be_sent_at_once_after_an_immediate_ack_is_required() {
        let mut acks = PendingAcks::new();
        let mut dedup = Dedup::new();

        // An ack-eliciting packet comes.
        dedup.insert(0);
        let now = Instant::now();
        acks.insert_one(0, now);
        acks.packet_received(now, 0, true, &dedup);

        assert!(!acks.ranges.is_empty());
        assert!(!acks.can_send());

        // As once max_ack_delay has passed.
        acks.set_immediate_ack_required();
        assert!(acks.can_send());
    }

    /// Verifies: REQ-QUIC-6. Technique: partition. Oracle: specification.
    ///
    /// The ACK delay counts from the arrival of the packet of the largest
    /// number: in order, out of order above, and out of order below, which
    /// keeps the earlier time.
    #[test]
    fn the_ack_delay_is_measured_from_the_largest_packet_received() {
        let mut acks = PendingAcks::new();
        let mut dedup = Dedup::new();

        let t1 = Instant::now();
        let t2 = t1 + Duration::from_millis(2);
        let t3 = t2 + Duration::from_millis(5);
        assert_eq!(acks.ack_delay(t1), Duration::ZERO);
        assert_eq!(acks.ack_delay(t2), Duration::ZERO);
        assert_eq!(acks.ack_delay(t3), Duration::ZERO);

        // In order.
        dedup.insert(0);
        acks.insert_one(0, t1);
        acks.packet_received(t1, 0, true, &dedup);
        assert_eq!(acks.ack_delay(t1), Duration::ZERO);
        assert_eq!(acks.ack_delay(t2), Duration::from_millis(2));
        assert_eq!(acks.ack_delay(t3), Duration::from_millis(7));

        // Out of order, above what was expected.
        dedup.insert(3);
        acks.insert_one(3, t2);
        acks.packet_received(t2, 3, true, &dedup);
        assert_eq!(acks.ack_delay(t2), Duration::ZERO);
        assert_eq!(acks.ack_delay(t3), Duration::from_millis(5));

        // Out of order, below: the earlier time stays.
        dedup.insert(2);
        acks.insert_one(2, t3);
        acks.packet_received(t3, 2, true, &dedup);
        assert_eq!(acks.ack_delay(t3), Duration::from_millis(5));
    }
    /// Verifies: REQ-QUIC-6. Technique: decision-table. Oracle: specification.
    ///
    /// Once packets 1 and 2 were acknowledged, packet 3, in order, waits for
    /// a second ack-eliciting packet or `max_ack_delay` (RFC 9000 section
    /// 13.2.2); packet 4, past a gap, and packet 0, below the largest
    /// received, are acknowledged at once (section 13.2.1).
    #[test]
    fn a_packet_out_of_order_is_acknowledged_at_once_and_one_in_order_waits() {
        for (next, at_once) in [(3, false), (4, true), (0, true)] {
            let mut acks = PendingAcks::new();
            let mut dedup = Dedup::new();
            let now = Instant::now();
            for number in [1, 2] {
                dedup.insert(number);
                acks.insert_one(number, now);
                acks.packet_received(now, number, true, &dedup);
            }
            assert!(acks.immediate_ack_required, "two ack-eliciting packets");
            acks.acks_sent();
            dedup.insert(next);
            acks.insert_one(next, now);
            acks.packet_received(now, next, true, &dedup);
            assert_eq!(acks.immediate_ack_required, at_once, "packet {next}");
        }
    }

    /// Verifies: REQ-QUIC-6. Technique: boundary. Oracle: invariant.
    ///
    /// The ranges owed an acknowledgement stay within the number that fits
    /// a packet of the minimum MTU: past it, the oldest range is dropped.
    #[test]
    fn the_ranges_owed_are_bounded_by_dropping_the_oldest() {
        let mut acks = PendingAcks::new();
        let now = Instant::now();
        let limit = MAX_ACK_BLOCKS as u64;
        for number in (0..limit).map(|range| 2 * range) {
            acks.insert_one(number, now);
        }
        assert_eq!(acks.ranges().len(), MAX_ACK_BLOCKS);
        assert_eq!(
            acks.ranges().iter().next().map(|range| range.start),
            Some(0)
        );
        acks.insert_one(2 * limit, now);
        assert_eq!(acks.ranges().len(), MAX_ACK_BLOCKS);
        assert_eq!(
            acks.ranges().iter().next().map(|range| range.start),
            Some(2)
        );
    }
}

/// The packets sent and what the peer reports of them.
mod sent_packets {
    use super::{
        EcnCounts, EcnInconsistent, Instant, PacketSpace, SentPacket, StreamMetaVec,
        ThinRetransmits,
    };
    use crate::congestion::delivery;

    /// A sent packet outside congestion control, ack-eliciting or not.
    fn packet(now: Instant, ack_eliciting: bool) -> SentPacket {
        SentPacket {
            path_generation: 0,
            time_sent: now,
            size: 0,
            delivery: None,
            ack_eliciting,
            largest_acked: None,
            retransmits: ThinRetransmits::default(),
            stream_frames: StreamMetaVec::new(),
        }
    }

    /// ECN counts of `ect0`, `ect1` and `ce`.
    fn counts(ect0: u64, ect1: u64, ce: u64) -> EcnCounts {
        EcnCounts { ect0, ect1, ce }
    }

    /// Verifies: REQ-QUIC-6, REQ-QUIC-17. Technique: boundary. Oracle: specification.
    ///
    /// A sent packet's record is kept small, as one is held for every packet
    /// in flight: upstream's 128 bytes, and the 48 of the delivery
    /// estimator's mark, which BBR's model of the path needs.
    #[test]
    fn the_sent_packet_record_stays_within_176_bytes() {
        let size = size_of::<SentPacket>();
        assert!(size <= 176, "a sent packet's record of {size} bytes");
        let mark = size_of::<Option<delivery::Mark>>();
        assert!(mark <= 48, "a delivery mark of {mark} bytes");
    }

    /// Verifies: REQ-QUIC-6, REQ-QUIC-1. Technique: decision-table. Oracle: specification.
    ///
    /// Each rule of RFC 9000 section 13.4.2.1's validation: counts that go
    /// down, grow by fewer than the packets acknowledged, name ECT(1) or
    /// too few ECT(0) and CE marks fail it; consistent counts pass, and say
    /// whether CE grew.
    #[test]
    fn ecn_counts_are_validated_against_the_packets_acknowledged() {
        let now = Instant::now();
        let cases = [
            (counts(5, 0, 0), 2, Err(EcnInconsistent::Ect0Regression)),
            (counts(10, 0, 0), 2, Err(EcnInconsistent::Ect1Regression)),
            (counts(10, 1, 0), 2, Err(EcnInconsistent::CeRegression)),
            (counts(11, 1, 1), 3, Err(EcnInconsistent::Bleaching)),
            (counts(10, 2, 1), 1, Err(EcnInconsistent::Corruption)),
            (counts(12, 1, 1), 2, Ok(false)),
            (counts(12, 1, 2), 3, Ok(true)),
        ];
        for (reported, newly_acked, expected) in cases {
            let mut space = PacketSpace::new(now);
            space.ecn_feedback = counts(10, 1, 1);
            assert_eq!(
                space.detect_ecn(newly_acked, reported),
                expected,
                "{reported:?} for {newly_acked} packets"
            );
        }
    }

    /// Verifies: REQ-QUIC-6, REQ-QUIC-16. Technique: partition. Oracle: specification.
    ///
    /// Each way the peer's ECN counts fail validation reads as what the
    /// peer's counts did.
    #[test]
    fn each_failed_ecn_validation_reads_as_what_the_counts_did() {
        for (inconsistent, said) in [
            (
                EcnInconsistent::Ect0Regression,
                "the peer's count of ECT(0) marks went down",
            ),
            (
                EcnInconsistent::Ect1Regression,
                "the peer's count of ECT(1) marks went down",
            ),
            (
                EcnInconsistent::CeRegression,
                "the peer's count of CE marks went down",
            ),
            (
                EcnInconsistent::Bleaching,
                "the peer counts fewer ECN marks than packets acknowledged: the marks were cleared on the way",
            ),
            (
                EcnInconsistent::Corruption,
                "the peer's ECN counts name ECT(1), which this end never sends, or fewer marks than it sent",
            ),
        ] {
            assert_eq!(inconsistent.to_string(), said);
        }
    }

    /// Verifies: REQ-QUIC-6. Technique: boundary. Oracle: invariant.
    ///
    /// Past a thousand non-ack-eliciting packets after the last
    /// ack-eliciting one, each new one makes the oldest forgotten; where
    /// the tail was taken some other way, as when a space is discarded,
    /// nothing is forgotten and nothing panics.
    #[test]
    fn the_tail_of_non_ack_eliciting_packets_kept_is_bounded() {
        let now = Instant::now();
        let mut space = PacketSpace::new(now);
        assert!(space.sent(0, packet(now, true)).is_none());
        for number in 1..=1_001 {
            assert!(space.sent(number, packet(now, false)).is_none());
        }
        let forgotten = space.sent(1_002, packet(now, false));
        assert!(forgotten.is_some_and(|packet| !packet.ack_eliciting));
        assert!(!space.sent_packets.contains_key(&1));

        space.sent_packets.clear();
        assert!(space.sent(1_003, packet(now, false)).is_none());
        assert_eq!(space.unacked_non_ack_eliciting_tail, 1);
        assert!(space.take(1_003).is_some());
        assert!(space.take(1_003).is_none());
        assert_eq!(space.unacked_non_ack_eliciting_tail, 0);
        assert!(space.take(1_004).is_none());
    }
}

/// What a space queues to send: probes and retired connection IDs.
mod queued {
    use super::{
        Instant, PacketSpace, Retransmits, Side, StreamsState, TransportErrorCode, VarInt,
    };

    /// Verifies: REQ-QUIC-6. Technique: decision-table. Oracle: specification.
    ///
    /// With no probe due nothing is queued; with one due and nothing new or
    /// in flight to send again, a PING goes (RFC 9002 section 6.2.4).
    #[test]
    fn a_probe_with_nothing_to_send_again_is_a_ping() {
        let zero = VarInt::from_u32(0);
        let streams = StreamsState::new(Side::Client, zero, zero, 0, zero, zero);
        let now = Instant::now();

        let mut space = PacketSpace::new(now);
        space.maybe_queue_probe(&streams);
        assert!(!space.ping_pending);

        space.loss_probes = 1;
        space.maybe_queue_probe(&streams);
        assert!(space.ping_pending);
    }

    /// Verifies: REQ-QUIC-1. Technique: boundary. Oracle: specification.
    /// Regression: RUSTSEC-2026-0339.
    ///
    /// Retired connection IDs are queued up to the bound, and a peer that
    /// makes more wait is refused with `CONNECTION_ID_LIMIT_ERROR`, nothing
    /// of the excess queued.
    #[test]
    fn queueing_more_retired_connection_ids_than_the_bound_is_a_limit_error() {
        let bound = Retransmits::MAX_PENDING_RETIRED_CIDS;
        let mut retransmits = Retransmits::default();
        assert_eq!(retransmits.retire_cids(0..bound), Ok(()));
        assert_eq!(
            retransmits
                .retire_cids(bound..bound + 1)
                .map_err(|error| error.code),
            Err(TransportErrorCode::CONNECTION_ID_LIMIT_ERROR)
        );
        assert_eq!(retransmits.retire_cids.len() as u64, bound);
    }
}

/// The packet numbers skipped against optimistic acknowledgements.
mod skipped_packet_numbers {
    use super::{Instant, PacketNumberFilter, PacketSpace, SpaceId, TransportErrorCode};
    use crate::connection::spaces::unpredictable_below;

    /// Verifies: REQ-QUIC-6. Technique: partition. Oracle: specification.
    ///
    /// The filter skips one of the first 64 packet numbers, and an
    /// acknowledgement of the application data space that names it -- a
    /// packet never sent -- is a `PROTOCOL_VIOLATION` (RFC 9000 section
    /// 21.4); a range beside it, or one of another space, is not.
    #[test]
    fn an_acknowledgement_of_the_skipped_packet_number_is_a_protocol_violation() {
        let mut filter = PacketNumberFilter::new().expect("the random source works");
        let mut space = PacketSpace::new(Instant::now());
        // Numbers are handed out in order until the first one skipped.
        let skipped = (0..64)
            .find(|&number| {
                filter
                    .allocate(&mut space)
                    .expect("the random source works")
                    != number
            })
            .expect("one of the first 64 numbers is skipped");

        assert_eq!(
            filter
                .check_ack(SpaceId::Data, skipped..=skipped)
                .map_err(|error| error.code),
            Err(TransportErrorCode::PROTOCOL_VIOLATION)
        );
        assert_eq!(
            filter.check_ack(SpaceId::Data, skipped + 1..=skipped + 1),
            Ok(())
        );
        assert_eq!(
            filter.check_ack(SpaceId::Handshake, skipped..=skipped),
            Ok(())
        );
    }

    /// Verifies: REQ-QUIC-6. Technique: partition of the bound -- 0, 1 (one
    /// value), 2 and more -- and a property of the draws. Oracle: the
    /// draw's specification (a peer must not predict which number is
    /// skipped): every draw is below its bound, the bounds 0 and 1 give 0,
    /// and of 66 draws below 2 not all are equal, which a fair draw fails
    /// with a chance of 2 * 2^-66 = 2^-65, below 2^-64, and a constant always.
    #[test]
    fn a_skipped_number_is_drawn_below_its_bound_and_never_a_constant() {
        let draw = |bound: u64| unpredictable_below(bound).expect("the random source works");
        assert_eq!(draw(0), 0);
        for _ in 0..66 {
            assert_eq!(draw(1), 0);
        }
        for bound in [2, 3, 64, 1 << 20, u64::MAX] {
            for _ in 0..66 {
                assert!(draw(bound) < bound, "{bound}");
            }
        }
        let draws: Vec<u64> = (0..66).map(|_| draw(2)).collect();
        assert!(
            draws.iter().any(|value| *value != draws[0]),
            "66 draws below 2 all {}: a constant, no draw",
            draws[0]
        );
    }
}
