// SPDX-License-Identifier: Apache-2.0
//
// After quinn-proto 0.11.19's tests of src/connection/pacing.rs, under the
// MIT licence or the Apache License 2.0; its notice is in this crate's
// ATTRIBUTION.md. Changed for atomos as decision 0382 records: every test
// names what it verifies.

//! The tests of the pacer: its capacity derived from the window and the
//! round trip and clamped to the bursts' bounds, rescaled as they change,
//! and the delay until its bucket has refilled.

use crate::connection::pacing::{BURST_INTERVAL_NANOS, MAX_BURST_SIZE, MIN_BURST_SIZE, Pacer};
use crate::{Duration, Instant};

/// The capacity a window gives over a round trip, unclamped.
fn capacity_of(window: u64, rtt: Duration) -> u64 {
    u64::try_from(u128::from(window) * BURST_INTERVAL_NANOS / rtt.as_nanos())
        .expect("the test's capacity fits a u64")
}

/// Verifies: REQ-QUIC-6. Technique: boundary. Oracle: invariant.
///
/// A time earlier than the pacer's last refill, with a round trip of zero,
/// delays nothing and does not panic.
#[test]
fn the_pacer_tolerates_a_time_earlier_than_its_last_update() {
    let old_instant = Instant::now();
    let new_instant = old_instant + Duration::from_micros(15);
    let rtt = Duration::from_micros(400);

    assert!(
        Pacer::new(rtt, 30000, 1500, new_instant)
            .delay(Duration::ZERO, 0, 1500, 1, old_instant)
            .is_none()
    );
    assert!(
        Pacer::new(rtt, 30000, 1500, new_instant)
            .delay(Duration::ZERO, 1600, 1500, 1, old_instant)
            .is_none()
    );
    assert!(
        Pacer::new(rtt, 30000, 1500, new_instant)
            .delay(Duration::ZERO, 1500, 1500, 3000, old_instant)
            .is_none()
    );
}

/// Verifies: REQ-QUIC-6. Technique: boundary. Oracle: specification.
///
/// A window of none -- which no controller has -- paces nothing rather
/// than dividing by it.
#[test]
fn a_window_of_no_bytes_paces_nothing() {
    let now = Instant::now();
    let rtt = Duration::from_millis(50);
    let mut pacer = Pacer::new(rtt, 15_000, 1500, now);
    pacer.tokens = 0;
    assert_eq!(pacer.delay(rtt, 1500, 1500, 0, now), None);
}

/// Verifies: REQ-QUIC-6. Technique: boundary. Oracle: specification.
///
/// A window beyond `u32::MAX` bytes is not paced, as the delay's arithmetic
/// takes the window as a `u32`; one at `u32::MAX` still is.
#[test]
fn a_window_beyond_four_gibibytes_paces_nothing() {
    let now = Instant::now();
    let rtt = Duration::from_millis(50);
    let largest = u64::from(u32::MAX);
    for (window, paced) in [(largest + 1, false), (largest, true)] {
        let mut pacer = Pacer::new(rtt, window, 1500, now);
        pacer.tokens = 0;
        assert_eq!(
            pacer.delay(rtt, 1500, 1500, window, now).is_some(),
            paced,
            "a window of {window} bytes"
        );
    }
}

/// Verifies: REQ-QUIC-6. Technique: boundary. Oracle: specification.
#[test]
fn the_pacer_derives_its_initial_burst_capacity_from_window_and_round_trip_time() {
    let window = 2_000_000;
    let mtu = 1500;
    let rtt = Duration::from_millis(50);
    let now = Instant::now();

    let pacer = Pacer::new(rtt, window, mtu, now);
    assert_eq!(pacer.capacity, capacity_of(window, rtt));
    assert_eq!(pacer.tokens, pacer.capacity);

    let pacer = Pacer::new(Duration::ZERO, window, mtu, now);
    assert_eq!(pacer.capacity, MAX_BURST_SIZE * u64::from(mtu));
    assert_eq!(pacer.tokens, pacer.capacity);

    let pacer = Pacer::new(rtt, 1, mtu, now);
    assert_eq!(pacer.capacity, MIN_BURST_SIZE * u64::from(mtu));
    assert_eq!(pacer.tokens, pacer.capacity);
}

/// Verifies: REQ-QUIC-6. Technique: state-transition. Oracle: specification.
///
/// A changed window or MTU rescales the capacity, and the tokens shrink with
/// it.
#[test]
fn the_pacer_rescales_its_capacity_when_window_or_mtu_change() {
    let window = 2_000_000;
    let mtu = 1500;
    let packet = u64::from(mtu);
    let rtt = Duration::from_millis(50);
    let now = Instant::now();

    let mut pacer = Pacer::new(rtt, window, mtu, now);
    assert_eq!(pacer.capacity, capacity_of(window, rtt));
    assert_eq!(pacer.tokens, pacer.capacity);
    let initial_tokens = pacer.tokens;

    pacer.delay(rtt, packet, mtu, window * 2, now);
    assert_eq!(pacer.capacity, capacity_of(2 * window, rtt));
    assert_eq!(pacer.tokens, initial_tokens);

    pacer.delay(rtt, packet, mtu, window / 2, now);
    assert_eq!(pacer.capacity, capacity_of(window / 2, rtt));
    assert_eq!(pacer.tokens, initial_tokens / 2);

    pacer.delay(rtt, packet, mtu * 2, window, now);
    assert_eq!(pacer.capacity, capacity_of(window, rtt));

    pacer.delay(rtt, packet, 20_000, window, now);
    assert_eq!(pacer.capacity, 20_000_u64 * MIN_BURST_SIZE);
}

/// Verifies: REQ-QUIC-6. Technique: scenario. Oracle: specification.
///
/// An empty bucket delays a send until four fifths of a burst interval,
/// and the refill is proportional to the time passed.
#[test]
fn the_pacer_delays_a_send_until_enough_tokens_refill() {
    let window = 2_000_000u64;
    let mtu = 1000;
    let packet = u64::from(mtu);
    let rtt = Duration::from_millis(50);
    let old_instant = Instant::now();

    let mut pacer = Pacer::new(rtt, window, mtu, old_instant);
    let packet_capacity = pacer.capacity / packet;

    for _ in 0..packet_capacity {
        assert_eq!(
            pacer.delay(rtt, packet, mtu, window, old_instant),
            None,
            "a packet goes at once while the bucket holds enough"
        );

        pacer.on_transmit(mtu);
    }

    let pace_duration = Duration::from_nanos(
        u64::try_from(BURST_INTERVAL_NANOS * 4 / 5).expect("1.6 ms fits a u64"),
    );

    assert_eq!(
        pacer
            .delay(rtt, packet, mtu, window, old_instant)
            .expect("the send is delayed")
            .duration_since(old_instant),
        pace_duration
    );

    // Half the tokens refill.
    assert_eq!(
        pacer.delay(rtt, packet, mtu, window, old_instant + pace_duration / 2),
        None
    );
    assert_eq!(pacer.tokens, pacer.capacity / 2);

    for _ in 0..packet_capacity / 2 {
        assert_eq!(
            pacer.delay(rtt, packet, mtu, window, old_instant),
            None,
            "a packet goes at once while the bucket holds enough"
        );

        pacer.on_transmit(mtu);
    }

    // Waiting longer than the refill takes fills the bucket whole.
    assert_eq!(
        pacer.delay(
            rtt,
            packet,
            mtu,
            window,
            old_instant + pace_duration * 3 / 2
        ),
        None
    );
    assert_eq!(pacer.tokens, pacer.capacity);
}
