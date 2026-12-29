// SPDX-License-Identifier: Apache-2.0
//
// After quinn-proto 0.11.19's tests of src/connection/pacing.rs, under the
// MIT licence or the Apache License 2.0; its notice is in this crate's
// ATTRIBUTION.md. Changed for atomos as decision 0382 records: every test
// names what it verifies; the rate and the burst are the controller's
// (05-quicbbr).

//! The tests of the pacer: a bucket of one burst, spent and refilled at the
//! controller's rate, the delay until it holds a burst again, a burst
//! smaller than a packet, and a path not paced.

use std::num::NonZeroU64;

use crate::congestion::Pacing;
use crate::connection::pacing::Pacer;
use crate::{Duration, Instant};

/// Pacing at `rate` bytes a second in bursts of `quantum` bytes.
fn pacing(rate: u64, quantum: u64) -> Pacing {
    Pacing {
        rate: NonZeroU64::new(rate).expect("the test's rate is not nought"),
        quantum,
    }
}

/// Verifies: REQ-QUIC-6. Technique: boundary. Oracle: invariant.
///
/// A time earlier than the pacer's last refill adds no tokens and does not
/// panic: a full bucket lets a packet go, an empty one delays it. Adapted:
/// upstream gave the pacer a window and a round trip of nought; the rate
/// and the burst are the controller's now.
#[test]
fn the_pacer_tolerates_a_time_earlier_than_its_last_update() {
    let earlier = Instant::now();
    let later = earlier + Duration::from_micros(15);
    let schedule = Some(pacing(1_000_000, 15_000));

    let mut pacer = Pacer::new(schedule, later);
    assert_eq!(pacer.delay(schedule, 1500, earlier), None);

    pacer.tokens = 0;
    assert_eq!(
        pacer.delay(schedule, 1500, earlier),
        Some(later + Duration::from_millis(15)),
        "the time is reckoned from the last refill, and nothing refilled"
    );
    assert_eq!(pacer.tokens, 0);
}

/// Verifies: REQ-QUIC-6. Technique: boundary. Oracle: specification.
///
/// A path the controller does not pace sends at once, however empty the
/// bucket; a bucket begun unpaced holds nothing.
#[test]
fn a_path_not_paced_sends_at_once() {
    let now = Instant::now();
    let mut pacer = Pacer::new(None, now);
    assert_eq!(pacer.tokens, 0);
    assert_eq!(pacer.delay(None, 1500, now), None);
}

/// Verifies: REQ-QUIC-6. Technique: scenario. Oracle: specification.
///
/// A new bucket holds one burst; spent, the next packet waits until the
/// controller's rate has refilled a whole burst, and the refill is
/// proportional to the time passed, never above a burst. Adapted from
/// upstream's pause and capacity tests: the rate and the burst are given,
/// no longer derived from a window and a round trip, which CUBIC's tests
/// hold now.
#[test]
fn the_pacer_delays_a_send_until_a_burst_refills_at_the_rate() {
    let start = Instant::now();
    let packet: u16 = 1000;
    let schedule = Some(pacing(10_000_000, 20_000));
    let mut pacer = Pacer::new(schedule, start);
    assert_eq!(pacer.tokens, 20_000);

    for _ in 0..20 {
        assert_eq!(
            pacer.delay(schedule, packet.into(), start),
            None,
            "a packet goes at once while the bucket holds enough"
        );
        pacer.on_transmit(packet);
    }

    // 20 kB at 10 MB/s: 2 ms.
    let refilled = start + Duration::from_millis(2);
    assert_eq!(pacer.delay(schedule, packet.into(), start), Some(refilled));

    // Half the time refills half the burst.
    assert_eq!(
        pacer.delay(schedule, packet.into(), start + Duration::from_millis(1)),
        None
    );
    assert_eq!(pacer.tokens, 10_000);

    // Waiting longer than a burst takes fills the bucket to a burst.
    pacer.tokens = 0;
    assert_eq!(
        pacer.delay(schedule, packet.into(), start + Duration::from_secs(1)),
        None
    );
    assert_eq!(pacer.tokens, 20_000);
}

/// Verifies: REQ-QUIC-6. Technique: boundary. Oracle: specification.
///
/// A burst smaller than the packet to send lets the packet wait for its own
/// bytes rather than for ever; a burst made smaller holds the bucket to it.
/// Adapted from upstream's test of a capacity rescaled as the window
/// changed: the burst is the controller's now.
#[test]
fn a_burst_smaller_than_a_packet_lets_the_packet_wait_for_its_own_bytes() {
    let start = Instant::now();
    let mut pacer = Pacer::new(Some(pacing(1_000_000, 20_000)), start);

    let small = Some(pacing(1_000_000, 500));
    assert_eq!(pacer.delay(small, 1500, start), None);
    assert_eq!(pacer.tokens, 1500, "the bucket holds the packet at most");

    pacer.on_transmit(1500);
    assert_eq!(
        pacer.delay(small, 1500, start),
        Some(start + Duration::from_micros(1500)),
        "1500 bytes at a megabyte a second"
    );
    assert_eq!(
        pacer.delay(small, 1500, start + Duration::from_micros(1500)),
        None
    );
}

/// Verifies: REQ-QUIC-6. Technique: boundary. Oracle: specification.
///
/// The time a burst takes is rounded up to the next nanosecond, so that the
/// bucket holds the burst when the sender asks again at that time.
#[test]
fn the_delay_is_rounded_up_so_that_the_burst_is_there_when_asked() {
    let start = Instant::now();
    // 10 bytes at 3 bytes a second: 3.33 s.
    let schedule = Some(pacing(3, 10));
    let mut pacer = Pacer::new(schedule, start);
    pacer.on_transmit(10);

    let asked = pacer.delay(schedule, 10, start).expect("delayed");
    assert_eq!(asked, start + Duration::from_nanos(3_333_333_334));
    assert_eq!(pacer.delay(schedule, 10, asked), None);
}

/// Verifies: REQ-QUIC-6. Technique: boundary. Oracle: invariant.
///
/// A bucket that stood full for a second lets one burst leave and no
/// more: the time it stood full refills nothing, and the next packet waits
/// for the rate.
#[test]
fn a_bucket_that_stood_full_lets_one_burst_leave() {
    let start = Instant::now();
    let packet: u16 = 1000;
    let schedule = Some(pacing(1_000_000, 4_000));
    let mut pacer = Pacer::new(schedule, start);

    let resumed = start + Duration::from_secs(1);
    for _ in 0..4 {
        assert_eq!(pacer.delay(schedule, packet.into(), resumed), None);
        pacer.on_transmit(packet);
    }
    assert_eq!(
        pacer.delay(schedule, packet.into(), resumed),
        Some(resumed + Duration::from_millis(4)),
        "a second burst waits for the rate"
    );
}

/// Verifies: REQ-QUIC-6. Technique: boundary. Oracle: specification.
///
/// A slow rate asked often loses no time to fractions of a byte: 1,000
/// bytes at 10,000 bytes a second, asked every 150 microseconds -- a byte
/// and a half each time -- are there after 100 ms, at the first asking
/// from then on.
#[test]
fn the_fractions_of_a_byte_a_refill_leaves_count_towards_the_next() {
    let start = Instant::now();
    let schedule = Some(pacing(10_000, 1_000));
    let mut pacer = Pacer::new(schedule, start);
    pacer.on_transmit(1_000);

    let asked = (0..1_000u32)
        .map(|asking| start + asking * Duration::from_micros(150))
        .find(|&now| pacer.delay(schedule, 1_000, now).is_none());
    assert_eq!(asked, Some(start + Duration::from_micros(100_050)));
}
