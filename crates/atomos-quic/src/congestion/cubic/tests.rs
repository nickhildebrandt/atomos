// SPDX-License-Identifier: Apache-2.0

//! Follows `quinn-proto`: `src/congestion/cubic.rs`,
//! `src/connection/pacing.rs`; each test renamed for what it verifies, the
//! pacer's of a burst derived from the window and the round trip held where
//! CUBIC sets it.
//!
//! The tests of CUBIC: fast convergence's reduction of `W_max` and of the
//! window, growth without overflow after a long period without loss, the
//! fall to the minimum window on persistent congestion with ssthresh
//! reduced once, the epoch begun by congestion avoidance without a loss
//! before it, a controller's copy, the order an event's losses, marks and
//! acknowledgements are taken in, a lost MTU probe taken as no congestion,
//! and the pacing it sets.

use std::num::NonZeroU64;

use crate::congestion::cubic::{
    BETA_CUBIC, Cubic, CubicConfig, MAX_BURST_SIZE, MIN_BURST_SIZE, bytes_of, float,
};
use crate::congestion::{
    Acked, BASE_DATAGRAM_SIZE, Controller, Event, Lost, LostProbe, Pacing, SendState,
};
use crate::connection::RttEstimator;
use crate::packet::SpaceId;
use crate::{Duration, Instant};

/// A path's MTU of the base datagram size.
const BASE_MTU: u16 = 1200;

/// The 1-RTT packet `number` of the base size, sent at `time_sent`,
/// acknowledged.
fn acked(number: u64, time_sent: Instant) -> Acked {
    Acked {
        space: SpaceId::Data,
        number,
        time_sent,
        size: BASE_MTU,
    }
}

/// The 1-RTT packet `number` of the base size, sent at `time_sent` onto an
/// empty path, lost.
fn lost(number: u64, time_sent: Instant) -> Lost {
    Lost {
        space: SpaceId::Data,
        number,
        time_sent,
        size: BASE_MTU,
        at_send: SendState {
            delivered: 0,
            in_flight: BASE_MTU.into(),
            lost: BASE_MTU.into(),
            app_limited: false,
        },
    }
}

/// An event at `now` that acknowledges `acked` and declares `lost` lost,
/// with an ECN mark of a packet sent at `ecn_marked` where there is one,
/// on a path of `rtt`; the connection not application-limited.
fn event<'a>(
    now: Instant,
    acked: &'a [Acked],
    lost: &'a [Lost],
    ecn_marked: Option<Instant>,
    rtt: &'a RttEstimator,
) -> Event<'a> {
    Event {
        now,
        acked,
        lost,
        lost_probe: None,
        persistent_congestion: false,
        ecn_marked,
        app_limited: false,
        window_limited: false,
        prior_in_flight: 0,
        in_flight: 0,
        sample: None,
        rtt,
    }
}

/// Verifies: REQ-QUIC-6. Technique: boundary. Oracle: specification.
///
/// A loss while the window is below `W_max` lowers `W_max` by fast
/// convergence (RFC 9438 section 4.7), and the window by `beta_cubic` once,
/// from the window, not from the `W_max` already lowered.
#[test]
fn fast_convergence_lowers_w_max_without_reducing_the_window_twice() {
    let now = Instant::now();
    let config = CubicConfig::default();
    let mut cubic = Cubic::new(&config, now, BASE_MTU);
    let window = 8 * BASE_DATAGRAM_SIZE;

    cubic.window = window;
    cubic.ssthresh = window;
    cubic.state.w_max = 12.0 * float(BASE_DATAGRAM_SIZE);

    cubic.on_congestion(now, now + Duration::from_millis(1));

    let expected_w_max = float(window) * (1.0 + BETA_CUBIC) / 2.0;
    assert!(
        (cubic.state.w_max - expected_w_max).abs() < f64::EPSILON * expected_w_max,
        "W_max {} is not {expected_w_max}",
        cubic.state.w_max
    );
    assert_eq!(cubic.ssthresh, bytes_of(float(window) * BETA_CUBIC));
    assert_eq!(cubic.window, cubic.ssthresh);
}

/// Verifies: REQ-QUIC-6. Technique: boundary. Oracle: specification.
///
/// After ten days without a congestion event `W_cubic` passes `u64::MAX`;
/// congestion avoidance still grows the window by one datagram, no more and
/// without overflow.
#[test]
fn congestion_avoidance_does_not_overflow_after_ten_lossless_days() {
    let now = Instant::now();
    let rtt = RttEstimator::new(Duration::from_millis(100));
    let config = CubicConfig::default();
    let mut cubic = Cubic::new(&config, now, BASE_MTU);

    // Straight into congestion avoidance.
    cubic.ssthresh = cubic.window;
    cubic.recovery_start_time = Some(now);
    let window = cubic.window;

    let later = now + Duration::from_hours(10 * 24);
    cubic.on_ack(later, later, BASE_DATAGRAM_SIZE, false, &rtt);

    assert_eq!(cubic.window, window + BASE_DATAGRAM_SIZE);
}

/// Verifies: REQ-QUIC-6. Technique: state-transition. Oracle: specification.
///
/// Persistent congestion (RFC 9002 section 7.6.2) drops the window to its
/// minimum of two datagrams and ends recovery, so that slow start runs again
/// up to a threshold `beta_cubic` below the window before the event, reduced
/// once (RFC 9438 section 4.8): the next acknowledgement grows the window by
/// every byte.
#[test]
fn persistent_congestion_drops_the_window_to_its_minimum_and_restarts_slow_start() {
    let now = Instant::now();
    let rtt = RttEstimator::new(Duration::from_millis(100));
    let config = CubicConfig::default();
    let mut cubic = Cubic::new(&config, now, BASE_MTU);
    let reduced = bytes_of(float(cubic.window) * BETA_CUBIC);

    let lost = now + Duration::from_millis(1);
    cubic.on_congestion(lost, now);
    cubic.on_persistent_congestion();

    let minimum = 2 * BASE_DATAGRAM_SIZE;
    assert_eq!(cubic.window(), minimum);
    assert_eq!(cubic.ssthresh, reduced.max(minimum));
    assert_eq!(cubic.recovery_start_time, None);
    assert_eq!(cubic.state.cwnd_inc, 0);

    // A packet sent before the loss is acknowledged: no recovery holds it back.
    cubic.on_ack(lost, now, BASE_DATAGRAM_SIZE, false, &rtt);
    assert_eq!(cubic.window(), minimum + BASE_DATAGRAM_SIZE);
}

/// Verifies: REQ-QUIC-6. Technique: boundary. Oracle: specification.
///
/// After quinn's `persistent_congestion_does_not_double_reduce_ssthresh`
/// (quinn 2a9f45e4, after 0.11.19): on persistent congestion ssthresh is the
/// window of eight datagrams before the event reduced by `beta_cubic`
/// exactly once (RFC 9438 sections 4.6 and 4.8), and only the window falls
/// to its minimum.
#[test]
fn persistent_congestion_reduces_ssthresh_by_beta_cubic_once() {
    let now = Instant::now();
    let config = CubicConfig::default();
    let mut cubic = Cubic::new(&config, now, BASE_MTU);
    let window = 8 * BASE_DATAGRAM_SIZE;
    cubic.window = window;
    cubic.ssthresh = window;
    cubic.state.w_max = float(window);

    cubic.on_congestion(now, now + Duration::from_millis(1));
    cubic.on_persistent_congestion();

    assert_eq!(cubic.ssthresh, bytes_of(float(window) * BETA_CUBIC));
    assert_eq!(cubic.window(), 2 * BASE_DATAGRAM_SIZE);
}

/// Verifies: REQ-QUIC-6. Technique: boundary. Oracle: specification.
///
/// Congestion avoidance reached with no congestion event before it starts
/// the cubic function's epoch at that acknowledgement, with `W_max` the
/// window and `K` nought; `W_cubic` one round trip on lies below the next
/// whole byte above the window, so the window does not grow yet.
#[test]
fn congestion_avoidance_without_an_earlier_loss_starts_its_epoch_at_the_window() {
    let now = Instant::now();
    let rtt = RttEstimator::new(Duration::from_millis(100));
    let config = CubicConfig::default();
    let mut cubic = Cubic::new(&config, now, BASE_MTU);
    cubic.ssthresh = cubic.window;
    let window = cubic.window;

    let acknowledged = now + Duration::from_millis(1);
    cubic.on_ack(acknowledged, now, BASE_DATAGRAM_SIZE, false, &rtt);

    assert_eq!(cubic.recovery_start_time, Some(acknowledged));
    assert!(
        (cubic.state.w_max - float(window)).abs() < f64::EPSILON,
        "W_max {} is not the window {window}",
        cubic.state.w_max
    );
    assert!(cubic.state.k.abs() < f64::EPSILON, "K {}", cubic.state.k);
    assert_eq!(cubic.window(), window);
    assert_eq!(cubic.state.cwnd_inc, 0);
}

/// Verifies: REQ-QUIC-6, REQ-QUIC-14. Technique: example. Oracle: invariant.
///
/// A controller's copy -- what a connection's new path starts with -- holds
/// its window, threshold and state, and goes on apart from the original.
#[test]
fn a_controller_s_copy_holds_its_state_and_goes_on_apart() {
    let now = Instant::now();
    let rtt = RttEstimator::new(Duration::from_millis(100));
    let config = CubicConfig::default();
    let mut cubic = Cubic::new(&config, now, BASE_MTU);
    cubic.on_congestion(now + Duration::from_millis(1), now);

    let mut copy = cubic.clone_box();
    assert_eq!(copy.window(), cubic.window());

    let later = now + Duration::from_secs(1);
    let declared = [lost(1, later)];
    copy.on_congestion_event(&event(later, &[], &declared, None, &rtt));
    assert!(copy.window() < cubic.window());
    cubic.on_ack(later, later, BASE_DATAGRAM_SIZE, false, &rtt);
    assert_eq!(
        copy.window(),
        bytes_of(float(cubic.ssthresh) * BETA_CUBIC).max(2 * BASE_DATAGRAM_SIZE)
    );
}

/// Verifies: REQ-QUIC-6. Technique: state-transition. Oracle: specification.
///
/// An acknowledgement that names packets and declares one lost is taken
/// in RFC 9002 appendix A.7's order: the loss first, so that the packets
/// acknowledged with it, sent before it was found, do not grow the window
/// it just reduced; a packet sent after the recovery began grows it again.
#[test]
fn a_loss_is_taken_before_the_acknowledgements_of_its_event() {
    let now = Instant::now();
    let rtt = RttEstimator::new(Duration::from_millis(100));
    let mut cubic = Cubic::new(&CubicConfig::default(), now, BASE_MTU);
    let window = cubic.window();
    let reduced = bytes_of(float(window) * BETA_CUBIC);

    let sent = now + Duration::from_millis(1);
    let arrived = now + Duration::from_millis(101);
    let acknowledged = [acked(2, sent)];
    let declared = [lost(1, sent)];
    cubic.on_congestion_event(&event(arrived, &acknowledged, &declared, None, &rtt));
    assert_eq!(
        cubic.window(),
        reduced,
        "the loss's reduction, nothing grown"
    );
    assert_eq!(
        cubic.state.cwnd_inc, 0,
        "the acknowledgement counted nothing"
    );

    let later = arrived + Duration::from_millis(1);
    let acknowledged_later = [acked(3, later)];
    let much_later = later + Duration::from_millis(100);
    cubic.on_congestion_event(&event(much_later, &acknowledged_later, &[], None, &rtt));
    assert!(
        cubic.state.cwnd_inc > 0,
        "a packet sent after recovery began counts towards the window again"
    );
    assert_eq!(cubic.recovery_start_time, Some(arrived));
}

/// Verifies: REQ-QUIC-6. Technique: state-transition. Oracle: specification.
///
/// An ECN congestion mark is a congestion event as a loss is (RFC 9002
/// section 7.1); a loss and a mark of one acknowledgement reduce the window
/// once, as both fall in the one recovery period.
#[test]
fn an_ecn_mark_reduces_the_window_once_with_a_loss_of_the_same_event() {
    let now = Instant::now();
    let rtt = RttEstimator::new(Duration::from_millis(100));
    let mut cubic = Cubic::new(&CubicConfig::default(), now, BASE_MTU);
    let window = cubic.window();
    let reduced = bytes_of(float(window) * BETA_CUBIC);
    let sent = now + Duration::from_millis(1);
    let arrived = now + Duration::from_millis(101);

    let mut marked = cubic.clone();
    marked.on_congestion_event(&event(arrived, &[], &[], Some(sent), &rtt));
    assert_eq!(marked.window(), reduced, "a mark alone reduces the window");

    let declared = [lost(1, sent)];
    cubic.on_congestion_event(&event(arrived, &[], &declared, Some(sent), &rtt));
    assert_eq!(cubic.window(), reduced, "a mark and a loss reduce it once");
}

/// Verifies: REQ-QUIC-6. Technique: example. Oracle: specification.
///
/// An MTU probe lost is no congestion (RFC 8899 section 4.4): an event
/// that declares only a probe lost leaves the window and the recovery as
/// they were, and the packets it acknowledges grow the window as without
/// the probe.
#[test]
fn a_lost_mtu_probe_reduces_nothing() {
    let now = Instant::now();
    let rtt = RttEstimator::new(Duration::from_millis(100));
    let mut cubic = Cubic::new(&CubicConfig::default(), now, BASE_MTU);
    let initial = cubic.window();
    let mut without = cubic.clone();
    let sent = now + Duration::from_millis(1);
    let arrived = now + Duration::from_millis(101);
    let acknowledged = [acked(2, sent)];

    let mut probed = event(arrived, &acknowledged, &[], None, &rtt);
    probed.lost_probe = Some(LostProbe {
        number: 1,
        size: 1_452,
    });
    cubic.on_congestion_event(&probed);
    without.on_congestion_event(&event(arrived, &acknowledged, &[], None, &rtt));
    assert_eq!(cubic.window(), without.window());
    assert!(cubic.window() > initial, "slow start grew the window");
    assert_eq!(cubic.recovery_start_time, None, "no recovery began");
}

/// Verifies: REQ-QUIC-6. Technique: example. Oracle: specification.
///
/// CUBIC paces its window over the smoothed round trip by RFC 9002 section
/// 7.7's `N` of 1.25, in bursts of what leaves in 2 ms; the burst is held
/// between 10 and 256 datagrams.
#[test]
fn cubic_paces_its_window_at_five_quarters_over_the_round_trip() {
    let now = Instant::now();
    let mut cubic = Cubic::new(&CubicConfig::default(), now, BASE_MTU);
    let mtu = u64::from(BASE_MTU);

    // 2 MB over 50 ms: 50 MB/s, and 80 kB in 2 ms.
    cubic.window = 2_000_000;
    let rtt = RttEstimator::new(Duration::from_millis(50));
    assert_eq!(
        cubic.pacing(&rtt),
        Some(Pacing {
            rate: NonZeroU64::new(50_000_000).expect("not nought"),
            quantum: 80_000,
        })
    );

    // A small window: the burst is ten datagrams all the same.
    cubic.window = 12_000;
    let pacing = cubic.pacing(&rtt).expect("paced");
    assert_eq!(pacing.rate.get(), 300_000);
    assert_eq!(pacing.quantum, MIN_BURST_SIZE * mtu);

    // A window of a gigabyte over a millisecond: 256 datagrams at most.
    cubic.window = 1 << 30;
    let short = RttEstimator::new(Duration::from_millis(1));
    assert_eq!(
        cubic.pacing(&short).expect("paced").quantum,
        MAX_BURST_SIZE * mtu
    );
}

/// Verifies: REQ-QUIC-6. Technique: boundary. Oracle: specification.
///
/// A path whose round trip measured nothing is not paced, rather than
/// divided by; a round trip so long that the window leaves at less than a
/// byte a second paces at a byte a second, never at none.
#[test]
fn cubic_paces_nothing_over_no_round_trip_and_at_least_a_byte_a_second() {
    let now = Instant::now();
    let cubic = Cubic::new(&CubicConfig::default(), now, BASE_MTU);

    assert_eq!(cubic.pacing(&RttEstimator::new(Duration::ZERO)), None);

    let ages = RttEstimator::new(Duration::from_secs(1_000_000));
    assert_eq!(cubic.pacing(&ages).expect("paced").rate, NonZeroU64::MIN);
}

/// Verifies: REQ-QUIC-6. Technique: state-transition. Oracle: specification.
///
/// Persistent congestion found while a recovery period holds back the
/// loss's own reduction still drops the window to its minimum (RFC 9002
/// appendix A.10, `OnPacketsLost`): an ECN mark of the same acknowledgement
/// began the recovery first.
#[test]
fn persistent_congestion_within_a_recovery_drops_the_window_all_the_same() {
    let now = Instant::now();
    let rtt = RttEstimator::new(Duration::from_millis(100));
    let mut cubic = Cubic::new(&CubicConfig::default(), now, BASE_MTU);
    let sent = now + Duration::from_millis(1);
    let arrived = now + Duration::from_millis(101);
    let declared = [lost(1, sent)];
    let mut persistent = event(arrived, &[], &declared, Some(sent), &rtt);
    persistent.persistent_congestion = true;

    cubic.on_congestion_event(&persistent);

    assert_eq!(cubic.window(), 2 * BASE_DATAGRAM_SIZE);
    assert_eq!(cubic.recovery_start_time, None);
}
