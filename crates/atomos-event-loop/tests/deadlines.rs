// SPDX-License-Identifier: Apache-2.0

//! What the one store of deadlines costs (measurement 0524, on which
//! decision 0149's amendment of 2026-12-29 rests): an insertion, a
//! cancellation, a re-arming -- a cancellation and an insertion, as a
//! connection's deadline moves at each of its phases -- and a firing -- the
//! earliest entry taken out as the time reaches it -- at 10, 1,000, 10,000
//! and 100,000 entries held; and what a periodic timer's firing costs
//! through the loop beside 100, 1,000 and 10,000 others, archreview-r88's
//! workload. Each is said as the median, the spread and the extremes of
//! its rounds, the rounds of every size interleaved (atomos-statistics). A
//! measurement, run by hand on a quiet machine in the release profile and
//! recorded; never a gate. That every entry comes out once, at its deadline
//! and in order is the store's property test's (`src/deadlines.rs`); here
//! each firing is held to the order too.

use std::hint::black_box;
use std::time::{Duration, Instant};

use atomos_event_loop::{DeadlineKey, Deadlines, EventLoop, TimeoutAction, Timer};
use atomos_statistics::Sample;

/// How far ahead a deadline is drawn: the reactor's longest phase, a
/// minute.
const HORIZON: u64 = 60_000_000_000;

/// How many operations of a kind a round takes at least, by repetition.
const OPERATIONS: usize = 100_000;

/// How many rounds each size is measured in: an odd count, whose median is
/// one of them.
const ROUNDS: usize = 21;

/// The sizes of the store measured.
const SIZES: [usize; 4] = [10, 1_000, 10_000, 100_000];

/// The timers beside one another in the loop's measurement.
const TIMERS: [usize; 3] = [100, 1_000, 10_000];

/// The firings a round of the loop's measurement takes at least.
const FIRINGS: usize = 50_000;

/// Deadlines drawn by xorshift64 (Marsaglia, "Xorshift RNGs", JSS 8, 2003):
/// the same sequence in every run.
struct Draw(u64);

impl Draw {
    /// The next number of the sequence below `bound`.
    fn below(&mut self, bound: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % bound
    }

    /// The next index below `count`.
    fn index(&mut self, count: usize) -> usize {
        let bound = u64::try_from(count).expect("a count of 64 bits");
        usize::try_from(self.below(bound)).expect("below a count")
    }
}

/// A deadline drawn within [`HORIZON`] of `now`.
fn drawn(draw: &mut Draw, now: Instant) -> Instant {
    now + Duration::from_nanos(draw.below(HORIZON))
}

/// The nanoseconds an operation of a round took: `took` over `operations`.
fn each(took: Duration, operations: usize) -> f64 {
    #[expect(
        clippy::cast_precision_loss,
        reason = "a round's nanoseconds and operations, exact below 2^53"
    )]
    let each = took.as_nanos() as f64 / operations as f64;
    each
}

/// What a round of one size measured, in nanoseconds an operation.
#[derive(Debug, Clone, Copy)]
struct Round {
    insert: f64,
    cancel: f64,
    rearm: f64,
    fire: f64,
}

/// One round at `size` entries held, its deadlines drawn from `seed`.
fn round(size: usize, seed: u64) -> Round {
    let origin = Instant::now();
    let mut draw = Draw(seed | 1);
    let mut now = origin;
    let mut deadlines = Deadlines::new();
    let mut held: Vec<DeadlineKey> = (0..size)
        .map(|value| deadlines.insert(drawn(&mut draw, now), value))
        .collect();
    let repetitions = OPERATIONS.max(size).div_ceil(size);
    let operations = repetitions * size;
    // Insertion and cancellation: `size` more inserted, then those
    // cancelled in an order drawn.
    let (mut inserting, mut cancelling) = (Duration::ZERO, Duration::ZERO);
    for _ in 0..repetitions {
        let at: Vec<Instant> = (0..size).map(|_| drawn(&mut draw, now)).collect();
        let started = Instant::now();
        let mut keys: Vec<DeadlineKey> = at
            .iter()
            .enumerate()
            .map(|(value, &at)| deadlines.insert(at, value))
            .collect();
        inserting += started.elapsed();
        for index in (1..keys.len()).rev() {
            keys.swap(index, draw.index(index + 1));
        }
        let started = Instant::now();
        for &key in &keys {
            black_box(deadlines.cancel(key));
        }
        cancelling += started.elapsed();
    }
    // Re-arming: `size` entries drawn, each cancelled and inserted again
    // at a deadline drawn.
    let mut rearming = Duration::ZERO;
    for _ in 0..repetitions {
        let picks: Vec<(usize, Instant)> = (0..size)
            .map(|_| (draw.index(size), drawn(&mut draw, now)))
            .collect();
        let started = Instant::now();
        for &(index, at) in &picks {
            black_box(deadlines.cancel(held[index]));
            held[index] = deadlines.insert(at, index);
        }
        rearming += started.elapsed();
    }
    // Firing: `size` more inserted, then the time moved from deadline to
    // deadline until `size` were taken out, each no earlier than the last.
    let (mut firing, mut fired) = (Duration::ZERO, 0);
    for _ in 0..repetitions {
        for value in 0..size {
            deadlines.insert(drawn(&mut draw, now), value);
        }
        let started = Instant::now();
        let mut due = 0;
        while due < size {
            let next = deadlines.next_deadline().expect("held");
            while let Some((deadline, value)) = deadlines.take_due(next) {
                assert!(deadline >= now, "out of order");
                now = deadline;
                black_box(value);
                due += 1;
            }
        }
        firing += started.elapsed();
        fired += due;
    }
    Round {
        insert: each(inserting, operations),
        cancel: each(cancelling, operations),
        rearm: each(rearming, operations),
        fire: each(firing, fired),
    }
}

/// `values` said as their median, spread and extremes.
fn said(values: &[f64]) -> String {
    let sample = Sample::new(values).expect("rounds, each finite");
    format!(
        "{:.1} (spread {:.1}; {:.1} to {:.1})",
        sample.median(),
        sample.spread(),
        sample.least(),
        sample.most()
    )
}

/// The nanoseconds a firing of `timers` periodic timers takes through the
/// loop, each asked to fire again at once: one round.
fn periodic(timers: usize) -> f64 {
    let mut event_loop = EventLoop::<usize>::new().expect("a loop");
    let handle = event_loop.handle();
    for _ in 0..timers {
        handle
            .insert_source(Timer::from_duration(Duration::ZERO), |_, fired| {
                *fired += 1;
                TimeoutAction::ToDuration(Duration::ZERO)
            })
            .expect("inserted");
    }
    let firings = FIRINGS.max(timers);
    let mut fired = 0;
    let started = Instant::now();
    while fired < firings {
        event_loop
            .dispatch(Some(Duration::ZERO), &mut fired)
            .expect("dispatched");
    }
    each(started.elapsed(), fired)
}

/// Verifies: decision 0149 as amended 2026-12-29 (one store of deadlines,
/// logarithmic in its entries), measurement 0524. Technique: scenario,
/// the four operations at four sizes. Oracle: invariant -- every firing no
/// earlier than the last -- and the numbers said, for the measurement's
/// record.
#[test]
#[ignore = "a measurement: run it with --ignored when the store of deadlines changes, in the \
            release profile and with --nocapture, on a quiet machine"]
fn the_store_s_operations_are_measured_at_four_sizes() {
    let mut rounds: Vec<Vec<Round>> = vec![Vec::new(); SIZES.len()];
    for turn in 0..ROUNDS {
        for (at, &size) in SIZES.iter().enumerate() {
            let seed =
                0x9E37_79B9_7F4A_7C15 ^ (u64::try_from(turn * SIZES.len() + at).expect("a turn"));
            rounds[at].push(round(size, seed));
        }
    }
    println!("nanoseconds an operation, median (spread; least to most) of {ROUNDS} rounds:");
    for (size, rounds) in SIZES.iter().zip(&rounds) {
        let of = |measure: fn(&Round) -> f64| said(&rounds.iter().map(measure).collect::<Vec<_>>());
        println!(
            "{size} held: insert {}, cancel {}, re-arm {}, fire {}",
            of(|round| round.insert),
            of(|round| round.cancel),
            of(|round| round.rearm),
            of(|round| round.fire)
        );
    }
}

/// Verifies: decision 0149 as amended 2026-12-29, measurement 0524
/// (archreview-r88: 3,262 ns a firing beside 10,000 timers, where a
/// re-arming was a pass over the whole heap). Technique: scenario, three
/// numbers of periodic timers. Oracle: the numbers said, for the
/// measurement's record.
#[test]
#[ignore = "a measurement: run it with --ignored when the loop's timers change, in the release \
            profile and with --nocapture, on a quiet machine"]
fn a_periodic_timer_s_firing_through_the_loop_is_measured() {
    let mut rounds: Vec<Vec<f64>> = vec![Vec::new(); TIMERS.len()];
    for _ in 0..ROUNDS {
        for (at, &timers) in TIMERS.iter().enumerate() {
            rounds[at].push(periodic(timers));
        }
    }
    println!("nanoseconds a firing, median (spread; least to most) of {ROUNDS} rounds:");
    for (timers, rounds) in TIMERS.iter().zip(&rounds) {
        println!("{timers} timers: {}", said(rounds));
    }
}
