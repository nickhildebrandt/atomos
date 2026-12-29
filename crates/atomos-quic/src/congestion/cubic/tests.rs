// SPDX-License-Identifier: Apache-2.0
//
// After quinn-proto 0.11.19's tests of src/congestion/cubic.rs, under the
// MIT licence or the Apache License 2.0; its notice is in this crate's
// ATTRIBUTION.md. Changed for atomos as decision 0382 records: every test
// names what it verifies.

//! The tests of CUBIC: fast convergence's reduction of `W_max` and of the
//! window, growth without overflow after a long period without loss, the
//! fall to the minimum window on persistent congestion with ssthresh
//! reduced once, the epoch begun by
//! congestion avoidance without a loss before it, and a controller's copy.

use std::sync::Arc;

use crate::congestion::cubic::{BETA_CUBIC, Cubic, CubicConfig, bytes_of, float};
use crate::congestion::{BASE_DATAGRAM_SIZE, Controller};
use crate::connection::RttEstimator;
use crate::{Duration, Instant};

/// A path's MTU of the base datagram size.
const BASE_MTU: u16 = 1200;

/// Verifies: REQ-QUIC-6. Technique: boundary. Oracle: specification.
///
/// A loss while the window is below `W_max` lowers `W_max` by fast
/// convergence (RFC 9438 section 4.7), and the window by `beta_cubic` once,
/// from the window, not from the `W_max` already lowered.
#[test]
fn fast_convergence_lowers_w_max_without_reducing_the_window_twice() {
    let now = Instant::now();
    let config = Arc::new(CubicConfig::default());
    let mut cubic = Cubic::new(config, now, BASE_MTU);
    let window = 8 * BASE_DATAGRAM_SIZE;

    cubic.window = window;
    cubic.ssthresh = window;
    cubic.state.w_max = 12.0 * float(BASE_DATAGRAM_SIZE);

    cubic.on_congestion_event(now, now + Duration::from_millis(1), false, 0);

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
    let config = Arc::new(CubicConfig::default());
    let mut cubic = Cubic::new(config, now, BASE_MTU);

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
    let config = Arc::new(CubicConfig::default());
    let mut cubic = Cubic::new(config, now, BASE_MTU);
    let reduced = bytes_of(float(cubic.window) * BETA_CUBIC);

    let lost = now + Duration::from_millis(1);
    cubic.on_congestion_event(lost, now, true, 0);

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
    let config = Arc::new(CubicConfig::default());
    let mut cubic = Cubic::new(config, now, BASE_MTU);
    let window = 8 * BASE_DATAGRAM_SIZE;
    cubic.window = window;
    cubic.ssthresh = window;
    cubic.state.w_max = float(window);

    cubic.on_congestion_event(now, now + Duration::from_millis(1), true, 0);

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
    let config = Arc::new(CubicConfig::default());
    let mut cubic = Cubic::new(config, now, BASE_MTU);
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
    let config = Arc::new(CubicConfig::default());
    let mut cubic = Cubic::new(config, now, BASE_MTU);
    cubic.on_congestion_event(now + Duration::from_millis(1), now, false, 0);

    let mut copy = cubic.clone_box();
    assert_eq!(copy.window(), cubic.window());
    assert_eq!(copy.initial_window(), cubic.initial_window());

    let later = now + Duration::from_secs(1);
    copy.on_congestion_event(later, later, false, 0);
    assert!(copy.window() < cubic.window());
    cubic.on_ack(later, later, BASE_DATAGRAM_SIZE, false, &rtt);
    assert_eq!(
        copy.window(),
        bytes_of(float(cubic.ssthresh) * BETA_CUBIC).max(2 * BASE_DATAGRAM_SIZE)
    );
}
