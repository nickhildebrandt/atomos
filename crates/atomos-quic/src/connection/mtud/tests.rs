// SPDX-License-Identifier: Apache-2.0
//
// After quinn-proto 0.11.19's tests of src/connection/mtud.rs, under the MIT
// licence or the Apache License 2.0; its notice is in this crate's
// ATTRIBUTION.md. Changed for atomos as decision 0382 records: every test
// names what it verifies, and the peer's maximum learnt during a search,
// which upstream held to a panic of debug builds, restarts the search.

//! The tests of path MTU discovery: the binary search's probes and their
//! retries, its bounds under the configuration and the peer's maximum, its
//! repetition after the interval, and the black hole detector's judgement
//! of loss bursts.

use crate::connection::mtud::{
    BLACK_HOLE_THRESHOLD, BlackHoleDetector, MtuDiscovery, Phase, SearchState,
};
use crate::packet::SpaceId;
use crate::{Duration, Instant, MAX_UDP_PAYLOAD, MtuDiscoveryConfig};

/// [`BLACK_HOLE_THRESHOLD`] as a packet number distance.
const THRESHOLD: u64 = BLACK_HOLE_THRESHOLD as u64;

/// Discovery from 1200 bytes under the default configuration.
fn default_mtud() -> MtuDiscovery {
    MtuDiscovery::new(1_200, 1_200, None, MtuDiscoveryConfig::default())
}

/// Discovery from 1200 bytes up to `upper_bound`.
fn mtud_up_to(upper_bound: u16) -> MtuDiscovery {
    let mut config = MtuDiscoveryConfig::default();
    config.upper_bound(upper_bound);
    MtuDiscovery::new(1_200, 1_200, None, config)
}

/// The phase of discovery that is switched on.
fn phase(mtud: &MtuDiscovery) -> Phase {
    mtud.state.as_ref().expect("discovery is switched on").phase
}

/// Whether the search has ended.
fn completed(mtud: &MtuDiscovery) -> bool {
    matches!(phase(mtud), Phase::Complete(_))
}

/// The number of loss bursts judged suspicious.
fn suspicious_loss_bursts(mtud: &MtuDiscovery) -> usize {
    mtud.black_hole_detector.suspicious_loss_bursts.len()
}

/// The latest packet of the loss burst being gathered, if any.
fn largest_non_probe_lost(mtud: &MtuDiscovery) -> Option<u64> {
    mtud.black_hole_detector
        .current_loss_burst
        .map(|burst| burst.latest_non_probe)
}

/// Runs the search to its end over a link that carries
/// `link_payload_size_limit` bytes; the sizes probed, in order.
fn drive_to_completion(
    mtud: &mut MtuDiscovery,
    now: Instant,
    link_payload_size_limit: u16,
) -> Vec<u16> {
    let mut probed_sizes = Vec::new();
    for probe_pn in 1..100 {
        let result = mtud.poll_transmit(now, probe_pn);

        if completed(mtud) {
            break;
        }

        let probe_size = result.expect("a search not ended sends a probe");
        probed_sizes.push(probe_size);

        if probe_size <= link_payload_size_limit {
            mtud.on_acked(SpaceId::Data, probe_pn, probe_size);
        } else {
            mtud.on_probe_lost();
        }
    }
    probed_sizes
}

/// The black hole detector, packet by packet.
mod black_holes {
    use super::{
        BlackHoleDetector, Duration, Instant, MtuDiscovery, Phase, THRESHOLD, default_mtud,
        largest_non_probe_lost, phase, suspicious_loss_bursts,
    };

    /// Verifies: REQ-QUIC-15. Technique: partition. Oracle: specification.
    #[test]
    fn a_loss_burst_containing_a_small_packet_is_not_suspicious() {
        let mut mtud = default_mtud();
        mtud.on_non_probe_lost(2, 1300);
        mtud.on_non_probe_lost(3, 1300);
        assert_eq!(largest_non_probe_lost(&mtud), Some(3));
        assert_eq!(suspicious_loss_bursts(&mtud), 0);

        mtud.on_non_probe_lost(4, 800);
        assert!(!mtud.black_hole_detected(Instant::now()));
        assert_eq!(largest_non_probe_lost(&mtud), None);
        assert_eq!(suspicious_loss_bursts(&mtud), 0);
    }

    /// Verifies: REQ-QUIC-15. Technique: partition. Oracle: specification.
    #[test]
    fn a_loss_burst_of_only_large_packets_counts_as_suspicious() {
        let mut mtud = default_mtud();
        mtud.on_non_probe_lost(2, 1300);
        mtud.on_non_probe_lost(3, 1300);
        assert_eq!(largest_non_probe_lost(&mtud), Some(3));
        assert_eq!(suspicious_loss_bursts(&mtud), 0);

        assert!(!mtud.black_hole_detected(Instant::now()));
        assert_eq!(largest_non_probe_lost(&mtud), None);
        assert_eq!(suspicious_loss_bursts(&mtud), 1);
    }

    /// Verifies: REQ-QUIC-15. Technique: boundary. Oracle: specification.
    #[test]
    fn checking_for_a_black_hole_without_losses_counts_no_burst() {
        let mut mtud = default_mtud();
        assert!(!mtud.black_hole_detected(Instant::now()));
        assert_eq!(suspicious_loss_bursts(&mtud), 0);
    }

    /// Verifies: REQ-QUIC-15. Technique: scenario. Oracle: specification.
    ///
    /// With discovery off, four separate loss bursts still mean a black
    /// hole, and the MTU falls to the minimum.
    #[test]
    fn disabled_mtu_discovery_still_detects_a_black_hole_and_falls_back_to_the_minimum() {
        let mut mtud = MtuDiscovery::disabled(1_400, 1_250);
        let now = Instant::now();

        for i in 0..4 {
            // No two packets are contiguous, so each is a burst of its own.
            mtud.on_non_probe_lost(i * 2, 1300);
        }

        assert!(mtud.black_hole_detected(now));
        assert_eq!(mtud.current_mtu, 1250);
        assert!(mtud.state.is_none());
    }

    /// Verifies: REQ-QUIC-15. Technique: boundary. Oracle: specification.
    #[test]
    fn two_loss_bursts_do_not_signal_a_black_hole() {
        let mut mtud = default_mtud();
        let now = Instant::now();

        for i in 0..2 {
            mtud.on_non_probe_lost(i, 1300);
            assert!(!mtud.black_hole_detected(now));
        }
    }

    /// Verifies: REQ-QUIC-15. Technique: boundary. Oracle: specification.
    ///
    /// Four loss bursts mean a black hole: the MTU falls to the minimum and
    /// the next search waits for the cooldown of 60 s.
    #[test]
    fn four_loss_bursts_signal_a_black_hole_and_schedule_the_next_search_a_minute_later() {
        let mut mtud = default_mtud();
        let now = Instant::now();

        for i in 0..4 {
            // No two packets are contiguous, so each is a burst of its own.
            mtud.on_non_probe_lost(i * 2, 1300);
        }

        assert!(mtud.black_hole_detected(now));
        assert_eq!(mtud.current_mtu, 1200);
        let Phase::Complete(next_mtud_activation) = phase(&mtud) else {
            panic!("the search did not end: {:?}", phase(&mtud));
        };
        assert_eq!(next_mtud_activation, now + Duration::from_secs(60));
    }

    /// Verifies: REQ-QUIC-15. Technique: boundary. Oracle: specification.
    ///
    /// Losses of packets larger than any acknowledged mean a black hole,
    /// but only past the threshold of bursts.
    #[test]
    fn losses_larger_than_any_acknowledged_packet_signal_a_black_hole_after_the_threshold() {
        let mut detector = BlackHoleDetector::new(1200);
        detector.on_non_probe_acked((THRESHOLD + 1) * 2, 1300);
        for i in 0..THRESHOLD {
            detector.on_non_probe_lost(i * 2, 1400);
        }
        assert!(!detector.black_hole_detected());
        detector.on_non_probe_lost(THRESHOLD * 2, 1400);
        assert!(detector.black_hole_detected());
    }

    /// Verifies: REQ-QUIC-15. Technique: partition. Oracle: specification.
    ///
    /// Losses followed, in the order sent, by a larger packet delivered do
    /// not mean a black hole.
    #[test]
    fn losses_before_a_larger_delivered_packet_do_not_signal_a_black_hole() {
        let mut detector = BlackHoleDetector::new(1200);
        detector.on_non_probe_acked((THRESHOLD + 1) * 2, 1500);
        for i in 0..=THRESHOLD {
            detector.on_non_probe_lost(i * 2, 1400);
        }
        assert!(!detector.black_hole_detected());
    }

    /// Verifies: REQ-QUIC-15. Technique: partition. Oracle: specification.
    ///
    /// Losses of packets smaller than one acknowledged before them still
    /// mean a black hole.
    #[test]
    fn losses_after_an_earlier_larger_delivery_still_signal_a_black_hole() {
        let mut detector = BlackHoleDetector::new(1200);
        detector.on_non_probe_acked(0, 1500);
        for i in 0..=THRESHOLD {
            detector.on_non_probe_lost(i * 2, 1400);
        }
        assert!(detector.black_hole_detected());
    }

    /// Verifies: REQ-QUIC-15. Technique: partition. Oracle: specification.
    ///
    /// A burst of packets of several sizes is judged by its smallest.
    #[test]
    fn a_loss_burst_is_judged_by_its_smallest_packet() {
        let mut detector = BlackHoleDetector::new(1200);
        detector.on_non_probe_acked((THRESHOLD + 1) * 3, 1400);
        for i in 0..=THRESHOLD {
            detector.on_non_probe_lost(i * 3, 1500);
            detector.on_non_probe_lost(i * 3 + 1, 1300);
        }
        assert!(!detector.black_hole_detected());
    }

    /// Verifies: REQ-QUIC-15. Technique: boundary. Oracle: specification.
    #[test]
    fn a_loss_burst_of_several_packets_counts_once() {
        let mut detector = BlackHoleDetector::new(1200);
        detector.on_non_probe_acked((THRESHOLD + 1) * 3, 1400);
        for i in 0..THRESHOLD {
            detector.on_non_probe_lost(i * 3, 1500);
            detector.on_non_probe_lost(i * 3 + 1, 1500);
        }
        assert!(!detector.black_hole_detected());
        detector.on_non_probe_lost(THRESHOLD * 3, 1500);
        assert!(detector.black_hole_detected());
    }

    /// Verifies: REQ-QUIC-15. Technique: partition. Oracle: specification.
    #[test]
    fn non_suspicious_bursts_do_not_hide_interleaved_suspicious_ones() {
        let mut detector = BlackHoleDetector::new(1200);
        detector.on_non_probe_acked((THRESHOLD + 1) * 4, 1400);
        for i in 0..=THRESHOLD {
            detector.on_non_probe_lost(i * 4, 1500);
            detector.on_non_probe_lost(i * 4 + 2, 1300);
        }
        assert!(detector.black_hole_detected());
    }

    /// Verifies: REQ-QUIC-15. Technique: partition. Oracle: specification.
    #[test]
    fn losses_after_a_delivery_are_suspicious_where_losses_before_it_were_not() {
        let mut detector = BlackHoleDetector::new(1200);
        detector.on_non_probe_acked((THRESHOLD + 1) * 2, 1400);
        for i in 0..=THRESHOLD {
            detector.on_non_probe_lost(i * 2, 1300);
        }
        assert!(
            !detector.black_hole_detected(),
            "losses of 1300 bytes before a delivery of 1400 are not suspicious"
        );
        for i in 0..=THRESHOLD {
            detector.on_non_probe_lost((THRESHOLD + 1 + i) * 2, 1300);
        }
        assert!(
            detector.black_hole_detected(),
            "losses of 1300 bytes after a delivery of 1400 are suspicious"
        );
    }

    /// Verifies: REQ-QUIC-15. Technique: scenario. Oracle: specification.
    ///
    /// Loss bursts before another delivery of the largest size seen so far
    /// are not suspicious: the delivery shows the path still carries that
    /// size, though it raises no `acked_mtu`. It is the steady state of a
    /// bulk transfer, where every packet is of full size and one
    /// acknowledgement both confirms new packets and reveals older losses.
    #[test]
    fn a_full_size_delivery_clears_the_full_size_bursts_sent_before_it() {
        let mut detector = BlackHoleDetector::new(1200);
        // A full-size packet was delivered long ago...
        detector.on_non_probe_acked(0, 1400);
        // ...and a newer one is delivered now, before loss detection runs.
        detector.on_non_probe_acked((THRESHOLD + 1) * 2, 1400);
        // Loss detection then finds bursts sent before that delivery.
        for i in 0..=THRESHOLD {
            detector.on_non_probe_lost(i * 2 + 1, 1400);
        }
        assert!(
            !detector.black_hole_detected(),
            "full-size losses before a full-size delivery are not suspicious"
        );
        // Full-size losses sent after the last delivery are suspicious still.
        for i in 0..=THRESHOLD {
            detector.on_non_probe_lost((THRESHOLD + 1 + i) * 2 + 1, 1400);
        }
        assert!(
            detector.black_hole_detected(),
            "full-size losses after the last full-size delivery are suspicious"
        );
    }

    /// Verifies: REQ-QUIC-15. Technique: state-transition. Oracle: specification.
    ///
    /// An acknowledgement makes the earlier loss bursts of its size no
    /// longer suspicious.
    #[test]
    fn an_acknowledgement_makes_earlier_bursts_of_the_same_size_non_suspicious() {
        let mut detector = BlackHoleDetector::new(1200);
        for i in 0..THRESHOLD {
            detector.on_non_probe_lost(i * 2, 1400);
        }
        detector.on_non_probe_acked(THRESHOLD * 2, 1400);
        detector.on_non_probe_lost(THRESHOLD * 2 + 1, 1400);
        assert!(!detector.black_hole_detected());
    }

    /// Verifies: REQ-QUIC-15. Technique: boundary. Oracle: invariant.
    ///
    /// Bursts finished between two checks for a black hole -- as several
    /// losses declared at once finish them -- are kept to the threshold and
    /// one more: past it, a burst replaces the least suspicious kept, of
    /// smaller packets than its own, and none replaces one of larger.
    #[test]
    fn past_the_threshold_a_burst_of_larger_packets_replaces_the_least_suspicious() {
        let mut detector = BlackHoleDetector::new(1200);
        let sizes = [1300, 1300, 1300, 1300, 1400, 1250];
        for (number, size) in (0..).step_by(10).zip(sizes) {
            // Each loss after a gap finishes the burst before it.
            detector.on_non_probe_lost(number, size);
        }
        let mut kept: Vec<u16> = detector
            .suspicious_loss_bursts
            .iter()
            .map(|burst| burst.smallest_packet_size)
            .collect();
        kept.sort_unstable();
        assert_eq!(kept, [1300, 1300, 1300, 1400]);

        // The last burst, of 1250 bytes, is finished now, and replaces none.
        assert!(detector.black_hole_detected());
        assert!(detector.suspicious_loss_bursts.is_empty());
    }

    /// Verifies: REQ-QUIC-15. Technique: state-transition. Oracle: specification.
    ///
    /// A probe lost after a black hole ended the search changes nothing: the
    /// search waits for the cooldown, and no probe is sent again.
    #[test]
    fn a_probe_lost_after_a_black_hole_ended_the_search_changes_nothing() {
        let mut mtud = default_mtud();
        let now = Instant::now();
        assert!(mtud.poll_transmit(now, 1).is_some());
        for i in 0..4 {
            mtud.on_non_probe_lost(10 + i * 2, 1300);
        }
        assert!(mtud.black_hole_detected(now));
        mtud.on_probe_lost();
        assert!(matches!(phase(&mtud), Phase::Complete(_)));
        assert_eq!(mtud.poll_transmit(now, 2), None);
        assert_eq!(mtud.current_mtu(), 1200);
    }

    /// Verifies: REQ-QUIC-15. Technique: state-transition. Oracle: specification.
    ///
    /// With discovery off, a lost probe -- of which none is sent -- changes
    /// nothing, and a path reset moves the MTU to the one given and makes the
    /// detector forget every loss, still without discovery.
    #[test]
    fn disabled_mtu_discovery_takes_a_reset_and_a_lost_probe_without_a_search() {
        let mut mtud = MtuDiscovery::disabled(1_400, 1_250);
        mtud.on_probe_lost();
        assert_eq!(mtud.current_mtu(), 1_400);
        for i in 0..3 {
            mtud.on_non_probe_lost(i * 2, 1300);
        }
        mtud.reset(1_300, 1_200);
        assert_eq!(mtud.current_mtu(), 1_300);
        assert!(mtud.state.is_none());
        assert_eq!(suspicious_loss_bursts(&mtud), 0);
        assert_eq!(largest_non_probe_lost(&mtud), None);
        assert!(!mtud.black_hole_detected(Instant::now()));
    }
}

/// The search for the path's MTU.
mod search {
    use super::{
        Duration, Instant, MAX_UDP_PAYLOAD, MtuDiscovery, MtuDiscoveryConfig, Phase, SearchState,
        SpaceId, completed, default_mtud, drive_to_completion, mtud_up_to, phase,
    };

    /// Verifies: REQ-QUIC-15. Technique: partition. Oracle: specification.
    #[test]
    fn disabled_mtu_discovery_sends_no_probes() {
        let mut mtud = MtuDiscovery::disabled(1_200, 1_200);
        assert_eq!(mtud.poll_transmit(Instant::now(), 0), None);
    }

    /// Verifies: REQ-QUIC-15. Technique: state-transition. Oracle: specification.
    ///
    /// A finished search sends nothing until the interval of 600 s has
    /// passed, then searches again from the MTU it found.
    #[test]
    fn a_completed_search_restarts_from_the_current_mtu_once_the_interval_elapses() {
        let mut mtud = mtud_up_to(9_000);
        let now = Instant::now();
        drive_to_completion(&mut mtud, now, 1_500);

        // Asked right after the end, it sends no probe.
        assert_eq!(mtud.poll_transmit(now, 42), None);
        assert!(completed(&mtud));
        assert_eq!(mtud.current_mtu, 1_471);

        // After the interval it does, from the MTU found.
        assert_eq!(
            mtud.poll_transmit(now + Duration::from_secs(600), 43),
            Some(5235)
        );

        let Phase::Searching(state) = phase(&mtud) else {
            panic!("no search runs: {:?}", phase(&mtud));
        };
        assert_eq!(state.lower_bound, 1_471);
        assert_eq!(state.upper_bound, 9_000);
    }

    /// Verifies: REQ-QUIC-15. Technique: boundary. Oracle: specification.
    ///
    /// A lost probe is sent twice more; lost a third time, a smaller one
    /// takes its place, halfway down to the lower bound.
    #[test]
    fn a_probe_lost_three_times_is_replaced_by_a_smaller_probe() {
        let mut mtud = default_mtud();
        let now = Instant::now();

        let probe_sizes: Vec<u16> = (0..4)
            .map(|pn| {
                let probe_size = mtud.poll_transmit(now, pn);
                mtud.on_probe_lost();
                probe_size.unwrap_or_else(|| panic!("no probe for packet {pn}"))
            })
            .collect();

        let first_probe_size = probe_sizes[0];
        assert_eq!(probe_sizes[1], first_probe_size);
        assert_eq!(probe_sizes[2], first_probe_size);

        let fourth_probe_size = probe_sizes[3];
        assert!(fourth_probe_size < first_probe_size);
        assert_eq!(
            fourth_probe_size,
            first_probe_size - (first_probe_size - 1_200) / 2 - 1
        );
    }

    /// Verifies: REQ-QUIC-15. Technique: boundary. Oracle: specification.
    #[test]
    fn the_peers_maximum_payload_size_caps_the_search() {
        let mut mtud = default_mtud();

        mtud.on_peer_max_udp_payload_size_received(1300);
        let probed_sizes = drive_to_completion(&mut mtud, Instant::now(), 1500);

        assert_eq!(
            mtud.state
                .as_ref()
                .map(|state| state.peer_max_udp_payload_size),
            Some(1300)
        );
        assert_eq!(mtud.current_mtu, 1300);
        assert_eq!(probed_sizes, [1250, 1275, 1300]);
        assert!(completed(&mtud));
    }

    /// Verifies: REQ-QUIC-15. Technique: boundary. Oracle: specification.
    #[test]
    fn a_known_peer_maximum_at_the_start_size_needs_no_probes() {
        let mut mtud = MtuDiscovery::new(1500, 1_200, Some(1400), MtuDiscoveryConfig::default());

        assert_eq!(mtud.current_mtu, 1400);
        assert_eq!(
            mtud.state
                .as_ref()
                .map(|state| state.peer_max_udp_payload_size),
            Some(1400)
        );

        let probed_sizes = drive_to_completion(&mut mtud, Instant::now(), 1500);

        assert_eq!(mtud.current_mtu, 1400);
        assert_eq!(probed_sizes, Vec::<u16>::new());
        assert!(completed(&mtud));
    }

    /// Verifies: REQ-QUIC-15, REQ-QUIC-1. Technique: state-transition. Oracle: specification.
    ///
    /// The peer's maximum learnt while a search runs -- which the handshake
    /// rules out, as probes start only once it is done -- panics nowhere:
    /// the search starts over below it, and no probe exceeds it.
    #[test]
    fn learning_the_peers_maximum_during_a_search_restarts_the_search_below_it() {
        let mut mtud = default_mtud();
        let now = Instant::now();
        assert_eq!(mtud.poll_transmit(now, 0), Some(1326));
        assert!(matches!(phase(&mtud), Phase::Searching(_)));

        mtud.on_peer_max_udp_payload_size_received(1300);
        assert!(matches!(phase(&mtud), Phase::Initial));

        let probed_sizes = drive_to_completion(&mut mtud, now, 1500);
        assert_eq!(probed_sizes, [1250, 1275, 1300]);
        assert_eq!(mtud.current_mtu, 1300);
        assert!(completed(&mtud));
    }

    /// Verifies: REQ-QUIC-15. Technique: scenario. Oracle: specification.
    #[test]
    fn a_fifteen_hundred_byte_link_is_found_with_four_probes() {
        let mut mtud = default_mtud();

        let probed_sizes = drive_to_completion(&mut mtud, Instant::now(), 1500);

        assert_eq!(probed_sizes, [1326, 1389, 1420, 1452]);
        assert_eq!(mtud.current_mtu, 1452);
        assert!(completed(&mtud));
    }

    /// Verifies: REQ-QUIC-15. Technique: scenario. Oracle: specification.
    #[test]
    fn a_fifteen_hundred_byte_link_is_found_from_a_ten_thousand_byte_upper_bound() {
        let mut mtud = mtud_up_to(10_000);

        let probed_sizes = drive_to_completion(&mut mtud, Instant::now(), 1500);

        assert_eq!(
            probed_sizes,
            [
                5600, 5600, 5600, 3399, 3399, 3399, 2299, 2299, 2299, 1749, 1749, 1749, 1474, 1611,
                1611, 1611, 1542, 1542, 1542, 1507, 1507, 1507,
            ]
        );
        assert_eq!(mtud.current_mtu, 1474);
        assert!(completed(&mtud));
    }

    /// Verifies: REQ-QUIC-15. Technique: boundary. Oracle: specification.
    #[test]
    fn with_no_probe_lost_the_search_reaches_the_largest_udp_payload() {
        let mut mtud = mtud_up_to(MAX_UDP_PAYLOAD);

        drive_to_completion(&mut mtud, Instant::now(), u16::MAX);

        assert_eq!(mtud.current_mtu, 65527);
        assert!(completed(&mtud));
    }

    /// Verifies: REQ-QUIC-15. Technique: scenario. Oracle: specification.
    ///
    /// With every other probe lost the search still reaches the largest
    /// UDP payload, in 25 rounds, one probe in flight at a time.
    #[test]
    fn with_every_other_probe_lost_the_search_still_reaches_the_largest_udp_payload() {
        let mut mtud = mtud_up_to(MAX_UDP_PAYLOAD);

        let now = Instant::now();
        let mut iterations = 0;
        for i in 1..100 {
            iterations += 1;

            let probe_pn = i * 2 - 1;
            let other_pn = i * 2;

            let result = mtud.poll_transmit(now, probe_pn);

            if completed(&mtud) {
                break;
            }

            let probe_size = result.expect("a search not ended sends a probe");
            assert!(mtud.in_flight_mtu_probe().is_some());

            // Nothing else goes while the probe is in flight.
            assert_eq!(mtud.poll_transmit(now, other_pn), None);

            if i % 2 == 0 {
                let previous_mtu = mtud.current_mtu;
                assert!(mtud.on_acked(SpaceId::Data, probe_pn, probe_size));
                assert!(mtud.current_mtu >= previous_mtu);
            } else {
                mtud.on_probe_lost();
            }
        }

        assert_eq!(iterations, 25);
        assert_eq!(mtud.current_mtu, 65527);
        assert!(completed(&mtud));
    }

    /// Verifies: REQ-QUIC-15. Technique: boundary. Oracle: specification.
    #[test]
    fn a_search_raises_its_upper_bound_to_a_higher_lower_bound() {
        let mut config = MtuDiscoveryConfig::default();
        config.upper_bound(1400);

        let state = SearchState::new(1500, u16::MAX, &config);
        assert_eq!(state.lower_bound, 1500);
        assert_eq!(state.upper_bound, 1500);
    }

    /// Verifies: REQ-QUIC-15. Technique: boundary. Oracle: specification.
    #[test]
    fn a_search_lowers_both_bounds_to_the_peers_maximum() {
        let mut config = MtuDiscoveryConfig::default();
        config.upper_bound(9000);

        let state = SearchState::new(1500, 1300, &config);
        assert_eq!(state.lower_bound, 1300);
        assert_eq!(state.upper_bound, 1300);
    }

    /// Verifies: REQ-QUIC-15. Technique: boundary. Oracle: specification.
    #[test]
    fn a_search_lowers_its_upper_bound_to_the_peers_maximum() {
        let mut config = MtuDiscoveryConfig::default();
        config.upper_bound(9000);

        let state = SearchState::new(1200, 1450, &config);
        assert_eq!(state.lower_bound, 1200);
        assert_eq!(state.upper_bound, 1450);
    }
}
