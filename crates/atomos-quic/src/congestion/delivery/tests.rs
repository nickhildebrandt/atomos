// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The tests of the delivery-rate estimator: a full pipe measured at its
//! exact rate, a path's idle time counted in no sample, compressed
//! acknowledgements given no rate, application-limited samples marked until
//! the data in flight is delivered, losses counted since a packet was sent,
//! the newest of packets sent at one time, and a bottleneck's rate never
//! exceeded where each packet is acknowledged as it arrives, whatever is
//! sent, lost and when.

use proptest::prelude::*;

use crate::congestion::delivery::{Estimator, Mark, Rate, RateSample};
use crate::{Duration, Instant};

/// A millisecond.
const MS: Duration = Duration::from_millis(1);

/// A packet sent and still awaited: its mark, when it was sent and its
/// bytes.
#[derive(Debug, Clone, Copy)]
struct Outstanding {
    mark: Mark,
    time_sent: Instant,
    size: u16,
}

/// Sends a packet of `size` bytes at `now` with `in_flight` bytes in flight.
fn send(estimator: &mut Estimator, now: Instant, in_flight: u64, size: u16) -> Outstanding {
    Outstanding {
        mark: estimator.on_sent(now, in_flight, size),
        time_sent: now,
        size,
    }
}

/// Acknowledges `sent` alone at `now` and takes the sample, compressed
/// intervals below `min_rtt` given no rate.
fn acknowledge(
    estimator: &mut Estimator,
    sent: Outstanding,
    now: Instant,
    min_rtt: Duration,
) -> Option<RateSample> {
    estimator.on_acked(now, sent.mark, sent.time_sent, sent.size);
    estimator.sample(min_rtt)
}

/// The rate `sample` measured.
fn rate_of(sample: Option<RateSample>) -> Rate {
    sample
        .expect("a packet of the path was acknowledged")
        .rate
        .expect("the interval gives a rate")
}

/// Verifies: REQ-QUIC-17. Technique: scenario. Oracle: specification.
///
/// A packet of 1,000 bytes sent each millisecond onto a path of 100 ms
/// that delivers each 100 ms later -- a megabyte a second -- is measured at
/// exactly a megabyte a second once the pipe is full: 100 packets over 100
/// ms, sending and acknowledging alike. Before, the first round measures
/// less, as its packets were sent before anything was delivered.
#[test]
fn a_full_pipe_is_measured_at_its_exact_rate() {
    let start = Instant::now();
    let rtt = 100 * MS;
    let mut estimator = Estimator::new(start);
    let mut in_flight: Vec<Outstanding> = Vec::new();
    let mut samples = Vec::new();

    for millisecond in 0..300u32 {
        let now = start + millisecond * MS;
        if millisecond >= 100 {
            let acked = in_flight.remove(0);
            samples.push(acknowledge(&mut estimator, acked, now, rtt));
        }
        let bytes = 1000 * u64::try_from(in_flight.len()).expect("fits");
        in_flight.push(send(&mut estimator, now, bytes, 1000));
    }

    let first = samples[0].expect("the first acknowledgement measures");
    assert_eq!(first.delivered, 1000);
    assert_eq!(
        first.rate,
        Some(Rate {
            bytes_per_second: 10_000,
            interval: rtt,
        })
    );
    assert!(
        samples[1..100]
            .iter()
            .all(|&sample| rate_of(sample).bytes_per_second < 1_000_000),
        "the first round is sent before anything is delivered"
    );
    for &sample in &samples[100..] {
        assert_eq!(
            rate_of(sample),
            Rate {
                bytes_per_second: 1_000_000,
                interval: rtt,
            }
        );
        let sample = sample.expect("measured");
        assert_eq!(sample.delivered, 100_000);
        assert_eq!(sample.at_send.in_flight, 100_000);
        assert!(!sample.at_send.app_limited);
        assert_eq!(sample.at_send.lost, 0);
    }
}

/// Verifies: REQ-QUIC-17. Technique: boundary. Oracle: specification.
///
/// A packet sent onto an empty path after an idle second begins a flight:
/// its sample spans its own round trip, not the idle time.
#[test]
fn an_idle_path_s_time_is_counted_in_no_sample() {
    let start = Instant::now();
    let mut estimator = Estimator::new(start);
    let first = send(&mut estimator, start, 0, 1200);
    acknowledge(&mut estimator, first, start + 50 * MS, 50 * MS).expect("measured");

    let resumed = start + Duration::from_secs(1);
    let second = send(&mut estimator, resumed, 0, 1200);
    let sample = acknowledge(&mut estimator, second, resumed + 50 * MS, 50 * MS).expect("measured");
    assert_eq!(
        sample.rate,
        Some(Rate {
            bytes_per_second: 24_000,
            interval: 50 * MS,
        })
    );
    assert_eq!(sample.delivered, 1200);
    assert_eq!(sample.at_send.delivered, 1200);
}

/// Verifies: REQ-QUIC-17. Technique: boundary. Oracle: specification.
///
/// An interval shorter than the path's minimum round trip shows
/// acknowledgements compressed on their way: the sample says what was
/// delivered, lost and in flight, and no rate; one as long gives a rate; an
/// acknowledgement of nothing gives no sample, and a sample is taken once.
#[test]
fn an_interval_below_the_minimum_round_trip_gives_no_rate() {
    let start = Instant::now();
    let mut estimator = Estimator::new(start);
    let compressed = send(&mut estimator, start, 0, 1000);
    let sample = acknowledge(&mut estimator, compressed, start + 40 * MS, 50 * MS)
        .expect("a packet of the path was acknowledged");
    assert_eq!(sample.rate, None);
    assert_eq!(sample.delivered, 1000);
    assert_eq!(sample.at_send.in_flight, 1000);

    let later = start + 100 * MS;
    let held = send(&mut estimator, later, 0, 1000);
    estimator.on_acked(later + 50 * MS, held.mark, held.time_sent, held.size);
    assert!(rate_of(estimator.sample(50 * MS)).interval >= 50 * MS);
    assert_eq!(estimator.sample(50 * MS), None, "taken once");

    let instant = send(&mut estimator, later + 60 * MS, 0, 1000);
    let sample = acknowledge(&mut estimator, instant, later + 60 * MS, Duration::ZERO)
        .expect("a packet of the path was acknowledged");
    assert_eq!(sample.rate, None, "no time passed: no rate");
}

/// Verifies: REQ-QUIC-17. Technique: state-transition. Oracle: specification.
///
/// Packets sent while the sender waits for the application are marked, and
/// so are their samples, until a byte beyond those in flight when it began
/// to wait is delivered; the packets sent after that are not.
#[test]
fn samples_are_application_limited_until_the_flight_is_delivered() {
    let start = Instant::now();
    let mut estimator = Estimator::new(start);
    let before = send(&mut estimator, start, 0, 1000);
    assert!(!estimator.app_limited());
    estimator.on_app_limited(1000);
    assert!(estimator.app_limited());
    let during = send(&mut estimator, start + MS, 1000, 1000);

    let first = acknowledge(&mut estimator, before, start + 50 * MS, 10 * MS).expect("measured");
    assert!(!first.at_send.app_limited, "sent before the sender waited");
    let still = send(&mut estimator, start + 50 * MS, 1000, 1000);
    assert!(
        still.mark.app_limited,
        "what was in flight is delivered, nothing beyond it yet"
    );

    let second = acknowledge(&mut estimator, during, start + 51 * MS, 10 * MS).expect("measured");
    assert!(second.at_send.app_limited, "sent while the sender waited");
    assert!(!estimator.app_limited());
    let after = send(&mut estimator, start + 51 * MS, 1000, 1000);
    let third = acknowledge(&mut estimator, after, start + 101 * MS, 10 * MS).expect("measured");
    assert!(
        !third.at_send.app_limited,
        "sent once what was in flight then was delivered"
    );
}

/// Verifies: REQ-QUIC-17. Technique: boundary. Oracle: specification.
///
/// A sender with nothing in flight that waits for the application marks
/// its next packets all the same: the end of the wait is the next byte
/// delivered.
#[test]
fn a_wait_with_nothing_in_flight_marks_the_next_packet() {
    let start = Instant::now();
    let mut estimator = Estimator::new(start);
    estimator.on_app_limited(0);
    let waited = send(&mut estimator, start, 0, 1000);
    let sample = acknowledge(&mut estimator, waited, start + 10 * MS, MS).expect("measured");
    assert!(sample.at_send.app_limited);
    let next = send(&mut estimator, start + 10 * MS, 0, 1000);
    let sample = acknowledge(&mut estimator, next, start + 20 * MS, MS).expect("measured");
    assert!(!sample.at_send.app_limited);
}

/// Verifies: REQ-QUIC-17. Technique: scenario. Oracle: specification.
///
/// A sample counts the bytes lost since its newest packet was sent, the
/// losses of its own event included, and the bytes in flight when that
/// packet left; an acknowledgement of several packets is measured by the
/// newest; a lost packet reports the path as it was when it left, and what
/// was lost since, itself included.
#[test]
fn a_sample_and_a_loss_count_the_losses_since_their_packet_was_sent() {
    let start = Instant::now();
    let mut estimator = Estimator::new(start);
    let early = send(&mut estimator, start, 0, 1000);
    let first_loss = send(&mut estimator, start, 1000, 500);
    let lost = send(&mut estimator, start + MS, 1500, 1200);
    let at_loss = estimator.on_lost(first_loss.size, first_loss.mark);
    assert_eq!(at_loss.lost, 500, "itself");
    assert_eq!(at_loss.in_flight, 1500);
    let newest = send(&mut estimator, start + 2 * MS, 1500, 1000);

    let now = start + 60 * MS;
    estimator.on_acked(now, newest.mark, newest.time_sent, newest.size);
    estimator.on_acked(now, early.mark, early.time_sent, early.size);
    let at_loss = estimator.on_lost(lost.size, lost.mark);
    assert_eq!(at_loss.lost, 1700, "the one after it was sent, and itself");
    assert_eq!(at_loss.in_flight, 2700);
    assert_eq!(at_loss.delivered, 0);
    assert!(!at_loss.app_limited);
    let sample = estimator.sample(10 * MS).expect("measured");

    assert_eq!(
        sample.at_send.lost, 1200,
        "the loss before it was sent is not its"
    );
    assert_eq!(sample.at_send.in_flight, 2500);
    assert_eq!(sample.at_send.delivered, 0);
    assert_eq!(sample.delivered, 2000);
    assert_eq!(
        rate_of(Some(sample)).interval,
        60 * MS,
        "the newest's delivery, not the early one's"
    );
}

/// Verifies: REQ-QUIC-17. Technique: boundary. Oracle: specification.
///
/// Packets sent at one time -- a batch of segmentation offload -- and
/// acknowledged together are measured by the last taken, the one of the
/// largest number: its delivered count and its bytes in flight.
#[test]
fn of_packets_sent_at_one_time_the_last_taken_is_the_newest() {
    let start = Instant::now();
    let mut estimator = Estimator::new(start);
    let batch: Vec<_> = (0..3u64)
        .map(|index| send(&mut estimator, start, index * 1000, 1000))
        .collect();
    let now = start + 20 * MS;
    for sent in &batch {
        estimator.on_acked(now, sent.mark, sent.time_sent, sent.size);
    }
    let sample = estimator.sample(MS).expect("measured");
    assert_eq!(sample.at_send.in_flight, 3000, "the last of the batch");
    assert_eq!(sample.delivered, 3000);
}

/// A packet of a bottleneck's model: when it is sent, its bytes, and
/// whether it is dropped before the bottleneck.
#[derive(Debug, Clone, Copy)]
struct Offered {
    gap: Duration,
    size: u16,
    dropped: bool,
}

/// What happens on the model's path at a time: a packet sent, acknowledged
/// or declared lost, by its index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Happening {
    Acked(usize),
    Lost(usize),
    Sent(usize),
}

/// Packets of any size sent at any times, a tenth dropped; the gap before
/// each is nought half the time, as a batch of segmentation offload sends
/// them.
fn offered() -> impl Strategy<Value = Vec<Offered>> {
    prop::collection::vec(
        (
            prop_oneof![Just(0u64), 0u64..2_000_000],
            1u16..=1500,
            prop::bool::weighted(0.1),
        )
            .prop_map(|(gap, size, dropped)| Offered {
                gap: Duration::from_nanos(gap),
                size,
                dropped,
            }),
        1..200,
    )
}

/// What happens on a path of a bottleneck of `rate` bytes a second that
/// serves packets in the order sent, each acknowledged `delay` after it
/// leaves the bottleneck, `offered` sent from `start`; in the order of
/// their times.
fn happenings(
    start: Instant,
    rate: u64,
    delay: Duration,
    offered: &[Offered],
) -> Vec<(Instant, Happening)> {
    let mut happenings = Vec::new();
    let mut sent_at = start;
    let mut bottleneck_free = start;
    for (index, packet) in offered.iter().enumerate() {
        sent_at += packet.gap;
        happenings.push((sent_at, Happening::Sent(index)));
        if packet.dropped {
            happenings.push((sent_at + 3 * delay + MS, Happening::Lost(index)));
        } else {
            let service =
                u64::try_from((u128::from(packet.size) * 1_000_000_000).div_ceil(u128::from(rate)))
                    .expect("fits");
            bottleneck_free = bottleneck_free.max(sent_at) + Duration::from_nanos(service);
            happenings.push((bottleneck_free + delay, Happening::Acked(index)));
        }
    }
    happenings.sort();
    happenings
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-QUIC-17. Technique: property. Oracle: invariant.
    ///
    /// Through a bottleneck of `rate` bytes a second that serves packets in
    /// the order sent, each acknowledged `delay` after it leaves the
    /// bottleneck, packets of any size sent at any times, some dropped
    /// before it: each acknowledgement gives a sample, with a rate wherever
    /// time passed -- no interval is shorter than the path's least round
    /// trip, `delay` -- and no rate above the bottleneck's, each its bytes
    /// over its interval.
    #[test]
    fn no_sample_exceeds_the_bottleneck_s_rate(
        rate in 100_000u64..100_000_000,
        delay in 1u64..100_000_000,
        offered in offered(),
    ) {
        let start = Instant::now();
        let delay = Duration::from_nanos(delay);
        let mut estimator = Estimator::new(start);
        let mut marks = vec![None; offered.len()];
        let mut in_flight = 0u64;
        for (now, happening) in happenings(start, rate, delay, &offered) {
            match happening {
                Happening::Sent(index) => {
                    let size = offered[index].size;
                    marks[index] = Some(send(&mut estimator, now, in_flight, size));
                    in_flight += u64::from(size);
                }
                Happening::Lost(index) => {
                    let sent = marks[index].expect("sent before declared lost");
                    estimator.on_lost(sent.size, sent.mark);
                    in_flight -= u64::from(sent.size);
                }
                Happening::Acked(index) => {
                    let sent = marks[index].expect("sent before acknowledged");
                    in_flight -= u64::from(sent.size);
                    let sample = acknowledge(&mut estimator, sent, now, delay);
                    let rate_measured = sample
                        .and_then(|sample| sample.rate)
                        .expect("an interval of at least a round trip");
                    prop_assert!(
                        rate_measured.bytes_per_second <= rate,
                        "measured {} above the bottleneck's {}",
                        rate_measured.bytes_per_second,
                        rate
                    );
                    let delivered = sample.map_or(0, |sample| sample.delivered);
                    let exact = u128::from(delivered) * 1_000_000_000
                        / rate_measured.interval.as_nanos();
                    prop_assert_eq!(u128::from(rate_measured.bytes_per_second), exact);
                }
            }
        }
    }

    /// Verifies: REQ-QUIC-17. Technique: property. Oracle: invariant.
    ///
    /// The same path, its receiver acknowledging every few packets at once,
    /// as a delayed acknowledgement does: each acknowledgement's sample is
    /// its newest packet's -- the one sent last, of those sent at one time
    /// the last named -- and counts every byte delivered since it left.
    #[test]
    fn an_acknowledgement_of_several_packets_is_measured_by_its_newest(
        rate in 100_000u64..100_000_000,
        delay in 1u64..100_000_000,
        every in 1usize..5,
        offered in offered(),
    ) {
        let start = Instant::now();
        let delay = Duration::from_nanos(delay);
        let mut estimator = Estimator::new(start);
        let mut marks = vec![None; offered.len()];
        let mut in_flight = 0u64;
        let mut delivered = 0u64;
        let mut waiting: Vec<Outstanding> = Vec::new();
        for (now, happening) in happenings(start, rate, delay, &offered) {
            match happening {
                Happening::Sent(index) => {
                    let size = offered[index].size;
                    marks[index] = Some(send(&mut estimator, now, in_flight, size));
                    in_flight += u64::from(size);
                }
                Happening::Lost(index) => {
                    let sent = marks[index].expect("sent before declared lost");
                    estimator.on_lost(sent.size, sent.mark);
                    in_flight -= u64::from(sent.size);
                }
                Happening::Acked(index) => {
                    waiting.push(marks[index].expect("sent before acknowledged"));
                    if waiting.len() < every {
                        continue;
                    }
                    for sent in &waiting {
                        in_flight -= u64::from(sent.size);
                        delivered += u64::from(sent.size);
                        estimator.on_acked(now, sent.mark, sent.time_sent, sent.size);
                    }
                    // The last of the latest, as `max_by_key` answers it.
                    let newest = waiting
                        .iter()
                        .max_by_key(|sent| sent.time_sent)
                        .copied()
                        .expect("an acknowledgement names a packet");
                    let sample = estimator.sample(Duration::ZERO).expect("a packet was named");
                    prop_assert_eq!(sample.at_send.delivered, newest.mark.delivered);
                    prop_assert_eq!(sample.at_send.in_flight, newest.mark.in_flight);
                    prop_assert_eq!(sample.delivered, delivered - newest.mark.delivered);
                    waiting.clear();
                }
            }
        }
    }
}
