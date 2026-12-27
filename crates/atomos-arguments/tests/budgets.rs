// SPDX-License-Identifier: Apache-2.0

//! The reader's budget: a command line as long as a person writes one is
//! read in a few microseconds, so that a program that reads its words
//! before it does anything else starts no later for it.
//!
//! Counted in what the code controls (§5d rule 45): the reading thread's
//! own time, the clock less what the thread waited for a processor
//! (`atomos_testkit::own_time::own_time`), which a loaded machine's run
//! queue does not fill. The budget is held at the median of rounds of many
//! reads, in the build the test runs in -- the plain test build, or the one
//! measured for coverage, which counts more and is held to the same bound.
//! Its breaker is in the test: the same line read, for each reading
//! counted, as often as fills twice the budget by the time one reading
//! took is counted beyond it. Measured on atomos-build11 on 2026-12-24 in
//! the test build: 5.0 us a reading.
//!
//! A coarse gate, a departure from M3.219's brief, which asked for the
//! budgets measured in release in the measurement stage: a regression of
//! less than four times passes it. That measurement -- a parse in 0.53 us,
//! a start in 948 us at the median and the binary's size, the onegrammar
//! study's figures -- comes with M3.220, when a program reads its words
//! through the reader (the coordinator's ruling of 2026-12-24).

mod common;

use std::time::Duration;

use atomos_arguments::{Asked, Environment, read};
use atomos_testkit::own_time::own_time;

use common::{PROGRAM, words};

/// What one reading may take of its thread's own time, at the median of
/// the rounds.
const BUDGET: Duration = Duration::from_micros(20);

/// The reads a round counts.
const READS: u32 = 2_000;

/// The rounds the median is taken of.
const ROUNDS: usize = 9;

/// The thread's own time of one reading of `line`, `times` over, at the
/// median of the rounds: each round's time divided by its reads.
fn per_reading(line: &[std::ffi::OsString], times: u32) -> Duration {
    let environment = Environment::default();
    let mut rounds: Vec<Duration> = (0..ROUNDS)
        .map(|_| {
            let ((), took) = own_time(|| {
                for _ in 0..READS * times {
                    let asked = read(&PROGRAM, std::hint::black_box(line), &environment);
                    assert!(matches!(asked, Ok(Asked::Run(_))), "{asked:?}");
                }
            });
            took / READS
        })
        .collect();
    rounds.sort();
    rounds[ROUNDS / 2]
}

/// Verifies: REQ-ARG-14. Technique: measured comparison (a long line of
/// every way a flag is given: a global flag before the command, a letter
/// with its argument attached, a long name's prefix, `=`, a choice, a
/// number, an optional operand and a required one). Oracle: the budget.
#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_command_line_is_read_within_its_budget() {
    let line = words(&[
        "-v",
        "install",
        "--settings",
        "router.yaml",
        "--form=json",
        "--cache-size=512",
        "-c3",
        "--programs",
        "/usr/lib/atomos",
        "--disk",
        "/dev/vda",
        "project.yaml",
        "router",
    ]);
    let took = per_reading(&line, 1);
    eprintln!(
        "one reading of {} words: {took:?} of its thread's own time at the median",
        line.len()
    );
    assert!(
        took <= BUDGET,
        "one reading took {took:?}, beyond {BUDGET:?}"
    );
    // The breaker: the line read, for each reading counted, as often as
    // fills twice the budget is counted beyond it.
    // At most 64 times, so that a reading counted as no time at all -- a
    // clock that counts nothing -- breaks the breaker rather than the run.
    let times = u32::try_from(2 * BUDGET.as_nanos() / took.as_nanos().max(1) + 1)
        .unwrap_or(u32::MAX)
        .min(64);
    let breaker = per_reading(&line, times);
    assert!(
        breaker > BUDGET,
        "{times} readings for one were counted {breaker:?}, within {BUDGET:?}"
    );
}
