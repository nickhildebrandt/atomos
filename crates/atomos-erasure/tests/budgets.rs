// SPDX-License-Identifier: Apache-2.0

//! The codec's budgets in the performance suite (roadmap M23.9;
//! s3-placement §8.2): encoding an 8+2 stripe of 256 KiB cells, and
//! making two lost data shards of it again, decoder and all, each at no
//! less than a 25 Gbit/s Ethernet link carries, 3.1 GB of data a second; and a
//! decoder made without a fixed cost, at most [`DECODER`] for any two
//! shards lost of 8+2 -- where reed-solomon-simd's costs about 100 microseconds
//! whatever it decodes.
//!
//! Each is counted on the thread's own time, the clock less what the
//! thread waited for a processor (§5d rule 45): a gate shares its machine,
//! and its run queue is no cost of the code. A rate is the median of
//! [`RUNS`] runs, so that a run slowed by a neighbour's use of the caches
//! does not decide it; the floors stand several times below what the
//! codec does on a build VM (measurement 0379), so that they judge a
//! codec become slower by its kind, not by a percent.
//!
//! Each budget has its breaker beside it, judged as the budget is: the
//! same work done [`BREAKER`] times over and counted as once, which no
//! codec as fast as the floor passes.
//!
//! The budgets are judged in every build but the one measured for
//! coverage (§5d rules 33 and 45). Run by hand, with the rates said:
//!
//! `cargo test --release -p atomos-erasure --test budgets -- --nocapture`

mod common;

use std::time::Duration;

use atomos_erasure::{Code, Codec, Decoder};
use atomos_test_harness::{Failed, Threads};
use atomos_testkit::budget::trial;
use atomos_testkit::own_time::own_time;

/// A budget, its work done as many times over as it is given.
type Budget = fn(usize) -> Result<(), Failed>;

/// A stripe's cell: 256 KiB (s3-placement §7.4).
const CELL: usize = 256 << 10;

/// The floor of a rate, in bytes of data a second: what a 25 Gbit/s Ethernet link
/// carries (s3-placement §8.2, item 3).
const FLOOR: f64 = 3.1e9;

/// The most a decoder of 8+2 for two lost shards may cost to make, for
/// the costliest of the 45 pairs a stripe can lose.
const DECODER: Duration = Duration::from_micros(20);

/// The runs a budget's median is taken of.
const RUNS: usize = 15;

/// The stripes a run codes.
const STRIPES: usize = 8;

/// The times a breaker does its budget's work.
const BREAKER: usize = 50;

/// The median of `RUNS` own times of `work`.
fn median(mut work: impl FnMut()) -> Duration {
    let mut times: Vec<Duration> = (0..RUNS).map(|_| own_time(&mut work).1).collect();
    times.sort_unstable();
    times[RUNS / 2]
}

/// The verdict on `bytes` coded in `time`: the rate at least the floor.
#[expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn rate(what: &str, bytes: usize, time: Duration) -> Result<(), Failed> {
    let rate =
        f64::from(u32::try_from(bytes).expect("a run codes less than 4 GiB")) / time.as_secs_f64();
    eprintln!("{what}: {:.2} GB/s of data on its own time", rate / 1e9);
    if rate >= FLOOR {
        Ok(())
    } else {
        Err(format!(
            "{what} at {:.2} GB/s, below the floor of {:.2} GB/s",
            rate / 1e9,
            FLOOR / 1e9
        )
        .into())
    }
}

/// The verdict on a decoder made in `time`: at most [`DECODER`].
#[expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn fixed(what: &str, time: Duration) -> Result<(), Failed> {
    eprintln!("{what}: {} ns on its own time", time.as_nanos());
    if time <= DECODER {
        Ok(())
    } else {
        Err(format!("{what} in {time:?}, beyond {DECODER:?}").into())
    }
}

/// A stripe of 8+2: its code, its data cells and room for its parity.
struct Stripe {
    code: Code,
    data: Vec<Vec<u8>>,
    parity: Vec<Vec<u8>>,
}

impl Stripe {
    fn new() -> Self {
        let code = Code::new(Codec::CauchyReedSolomon, 8, 2).expect("8+2");
        let data = (0..8)
            .map(|shard| common::bytes(0x5712, shard, CELL))
            .collect();
        let mut stripe = Self {
            code,
            data,
            parity: vec![vec![0; CELL]; 2],
        };
        stripe.encode();
        stripe
    }

    fn encode(&mut self) {
        let inputs: Vec<&[u8]> = self.data.iter().map(Vec::as_slice).collect();
        let mut outputs: Vec<&mut [u8]> = self.parity.iter_mut().map(Vec::as_mut_slice).collect();
        self.code
            .encode(&inputs, &mut outputs)
            .expect("framed cells");
    }

    /// Data shards 0 and 5 made again from the rest, by a decoder made
    /// for them.
    fn reconstruct(&self, made: &mut [Vec<u8>]) {
        let decoder = self.decoder();
        let present: Vec<&[u8]> = [1, 2, 3, 4, 6, 7]
            .iter()
            .map(|&shard| self.data[shard].as_slice())
            .chain(self.parity.iter().map(Vec::as_slice))
            .collect();
        let mut outputs: Vec<&mut [u8]> = made.iter_mut().map(Vec::as_mut_slice).collect();
        decoder
            .decode(&present, &mut outputs)
            .expect("framed cells");
    }

    fn decoder(&self) -> Decoder {
        self.code
            .decoder(&[1, 2, 3, 4, 6, 7, 8, 9], &[0, 5])
            .expect("eight present")
    }
}

/// Verifies: REQ-ERASURE-21. Technique: scenario. Oracle: specification
/// -- the floor of a 25 Gbit/s Ethernet link.
fn encoding_keeps_its_budget(times: usize) -> Result<(), Failed> {
    let mut stripe = Stripe::new();
    let time = median(|| {
        for _ in 0..STRIPES * times {
            stripe.encode();
        }
    });
    rate("encoding 8+2", 8 * CELL * STRIPES, time)
}

/// Verifies: REQ-ERASURE-22. Technique: scenario. Oracle: specification
/// -- the floor of a 25 Gbit/s Ethernet link, the decoder made for each stripe.
fn reconstruction_keeps_its_budget(times: usize) -> Result<(), Failed> {
    let stripe = Stripe::new();
    let mut made = vec![vec![0; CELL]; 2];
    let time = median(|| {
        for _ in 0..STRIPES * times {
            stripe.reconstruct(&mut made);
        }
    });
    if made != [stripe.data[0].clone(), stripe.data[5].clone()] {
        return Err("the reconstruction made other cells than were lost".into());
    }
    rate("reconstructing two of 8+2", 8 * CELL * STRIPES, time)
}

/// Verifies: REQ-ERASURE-23. Technique: scenario, exhaustive (every pair
/// of lost shards). Oracle: specification -- a decoder of 8+2 for any two
/// lost shards made in at most [`DECODER`], judged by the costliest pair's
/// median.
fn a_decoder_is_made_without_a_fixed_cost(times: usize) -> Result<(), Failed> {
    let code = Code::new(Codec::CauchyReedSolomon, 8, 2).expect("8+2");
    let mut costliest = Duration::ZERO;
    for first in 0..10 {
        for second in first + 1..10 {
            let present: Vec<usize> = (0..10)
                .filter(|&shard| shard != first && shard != second)
                .collect();
            let time = median(|| {
                for _ in 0..times {
                    std::hint::black_box(
                        code.decoder(&present, &[first, second])
                            .expect("eight present"),
                    );
                }
            });
            costliest = costliest.max(time);
        }
    }
    fixed(
        "a decoder of 8+2 for the costliest two lost shards",
        costliest,
    )
}

/// Each budget's breaker: its work done [`BREAKER`] times and counted as
/// once, which its judgement fails.
fn broken(budget: Budget) -> Result<(), Failed> {
    match budget(BREAKER) {
        Ok(()) => Err("a budget's work done 50 times over passed it".into()),
        Err(_) => Ok(()),
    }
}

fn main() -> std::process::ExitCode {
    atomos_test_harness::main(Threads::Asked, |_| {
        let budgets: [(&str, Budget); 3] = [
            ("encoding_keeps_its_budget", encoding_keeps_its_budget),
            (
                "reconstruction_keeps_its_budget",
                reconstruction_keeps_its_budget,
            ),
            (
                "a_decoder_is_made_without_a_fixed_cost",
                a_decoder_is_made_without_a_fixed_cost,
            ),
        ];
        let mut trials = Vec::new();
        for (name, budget) in budgets {
            trials.push(trial(name, move || budget(1)));
            trials.push(trial(&format!("{name}_fails_its_breaker"), move || {
                broken(budget)
            }));
        }
        trials
    })
}
