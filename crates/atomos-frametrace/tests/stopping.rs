// SPDX-License-Identifier: Apache-2.0

//! Measurement 0344, its latency and frame-time parts: how many samples a
//! claim judged by its 95th percentile needs when it stops as soon as its
//! confidence sequence decides (decision 0343), against the fixed count a
//! claim took before -- for a latency 100 by default, 300 by hand (FL-8);
//! for a first frame a batch of 20 runs -- judged by the nearest rank and
//! the binomial interval it had then.
//!
//! The values are the laptop's own: the 100 motions each of the pointer
//! and the touchpad its claims measured on 2026-12-23
//! (`fixtures/i915/*.ns`), and the first frames of the 20 runs of the
//! overview and the window switcher of measurement 0184
//! (`fixtures/i915/first-frames.us`). A run draws from them at random with
//! replacement -- the distribution the laptop showed, as many times as a
//! run asks -- moved as a whole so that its 95th percentile lies where a
//! scenario puts it against its budget. Every draw is seeded, so the table
//! is the same each time.

use atomos_frametrace::latency;
use atomos_statistics::{BudgetSequence, Level, Sample, Standing};

/// How a claim is judged: its budget, the samples it reads its sequence
/// after, its most, and the two fixed counts the former rule took.
struct Rule {
    budget_ns: i64,
    batch: usize,
    most: usize,
    fixed: [usize; 2],
}

/// FL-8 on the laptop: its refresh, 16,655,787 ns, and a millisecond; a
/// recording of 50 motions, at most 1,000; formerly 100 or 300.
const LATENCY: Rule = Rule {
    budget_ns: 17_655_787,
    batch: 50,
    most: 1_000,
    fixed: [100, 300],
};

/// The first frame on the laptop: two refreshes of 16,655,000 ns (decision
/// 0225); a claim's ten runs at a time, at most 300; formerly a batch of
/// 20, or 100.
const FIRST_FRAME: Rule = Rule {
    budget_ns: 33_310_000,
    batch: 10,
    most: 300,
    fixed: [20, 100],
};

/// The runs drawn for each scenario.
const RUNS: u32 = 400;

/// A seeded source of uniform draws: xorshift64* (Vigna, 2016).
struct Draws(u64);

impl Draws {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        let drawn = self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 32;
        usize::try_from(drawn).expect("32 bits") % bound
    }
}

/// The values the laptop measured in the fixture `name`, a line each, in
/// nanoseconds, its lines in `unit`s of a nanosecond.
fn laptop(name: &str, unit: i64) -> Vec<i64> {
    let path = format!("{}/tests/fixtures/i915/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{path}: {}", atomos_error::said(&error)))
        .lines()
        .map(|line| line.parse::<i64>().expect("a whole number") * unit)
        .collect()
}

/// The population's own 95th percentile, `inf {x : F(x) >= 0.95}`: of
/// `values` in order, the `ceil(0.95 n)`-th.
fn population_p95(values: &[i64]) -> i64 {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    sorted[(sorted.len() * 95).div_ceil(100) - 1]
}

/// The binomial order statistics' interval of the 95th percentile at 95 %
/// for `count` values, as atomos-frametrace's former `interval` chose them
/// (David and Nagaraja, section 7.1): the ranks, from one, of the lower and
/// the upper bound, either none where the count is too small for it.
fn binomial_ranks(count: usize) -> (Option<usize>, Option<usize>) {
    let mut below = Vec::with_capacity(count + 1);
    let (mut sum, mut logarithm) = (
        0.0,
        f64::from(u32::try_from(count).expect("small")) * 0.05_f64.ln(),
    );
    let odds = 0.95_f64.ln() - 0.05_f64.ln();
    for k in 0..=count {
        sum += logarithm.exp();
        below.push(sum.min(1.0));
        let (k, n) = (
            f64::from(u32::try_from(k).expect("small")),
            f64::from(u32::try_from(count).expect("small")),
        );
        logarithm += (n - k).ln() - (k + 1.0).ln() + odds;
    }
    let lower = (1..=count).rev().find(|&l| below[l - 1] <= 0.025);
    let upper = (1..=count).find(|&u| below[u - 1] >= 0.975);
    (lower, upper)
}

/// How a run of a fixed `count` stood, by the former rule: the nearest
/// rank's point against the budget, decided where its binomial interval
/// lies wholly on one side.
fn fixed(samples: &[i64], budget_ns: i64) -> Standing {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let point = sorted[(sorted.len() * 95).div_ceil(100) - 1];
    let (lower, upper) = binomial_ranks(sorted.len());
    if point <= budget_ns {
        if upper.is_some_and(|rank| sorted[rank - 1] <= budget_ns) {
            Standing::Within
        } else {
            Standing::WithinNarrowly
        }
    } else if lower.is_some_and(|rank| sorted[rank - 1] > budget_ns) {
        Standing::Above
    } else {
        Standing::AboveNarrowly
    }
}

/// What a scenario's runs came to.
#[derive(Default)]
struct Tally {
    /// Samples each sequential run took, at the end of the recording that
    /// decided it or at the most.
    taken: Vec<usize>,
    /// Sequential runs decided rightly, wrongly, and not at all.
    right: u32,
    wrong: u32,
    undecided: u32,
    /// Fixed runs of the rule's two counts: decided rightly, wrongly; read
    /// by the point rightly.
    fixed: [[u32; 3]; 2],
}

/// `RUNS` runs drawn from `values` moved by `shift_ns`, whose 95th
/// percentile is then within the budget where `within`, judged by `rule`.
fn scenario(values: &[i64], shift_ns: i64, within: bool, rule: &Rule, draws: &mut Draws) -> Tally {
    let moved: Vec<i64> = values.iter().map(|value| value + shift_ns).collect();
    let mut tally = Tally::default();
    for _ in 0..RUNS {
        let resampled: Vec<i64> = (0..rule.most)
            .map(|_| moved[draws.below(moved.len())])
            .collect();
        let mut judged =
            BudgetSequence::of_integer(latency::LEVEL, rule.budget_ns, latency::CONFIDENCE);
        let mut taken = 0;
        for batch in resampled.chunks(rule.batch) {
            for sample in batch {
                judged.observe_integer(*sample);
            }
            taken += batch.len();
            if judged.decided_at().is_some() {
                break;
            }
        }
        tally.taken.push(taken);
        match judged.standing().expect("samples") {
            Standing::Within if within => tally.right += 1,
            Standing::Above if !within => tally.right += 1,
            Standing::Within | Standing::Above => tally.wrong += 1,
            _ => tally.undecided += 1,
        }
        for (index, count) in rule.fixed.into_iter().enumerate() {
            let standing = fixed(&resampled[..count], rule.budget_ns);
            let row = &mut tally.fixed[index];
            match standing {
                Standing::Within | Standing::Above if standing.holds() == within => row[0] += 1,
                Standing::Within | Standing::Above => row[1] += 1,
                _ => {}
            }
            if standing.holds() == within {
                row[2] += 1;
            }
        }
    }
    tally
}

/// The rows of the table of `name`'s `values` judged by `rule`, a row a
/// scenario: as measured, and its 95th percentile put `offsets_ns` from
/// the budget.
#[must_use]
fn table(
    name: &str,
    values: &[i64],
    rule: &Rule,
    offsets_ns: &[i64],
    draws: &mut Draws,
) -> Vec<String> {
    let p95 = population_p95(values);
    let scenarios: Vec<(String, i64)> = std::iter::once(("as measured".to_owned(), 0))
        .chain(offsets_ns.iter().map(|offset| {
            (
                format!(
                    "{:+.2} ms",
                    f64::from(i32::try_from(offset / 1_000).expect("small")) / 1000.0
                ),
                rule.budget_ns + offset - p95,
            )
        }))
        .collect();
    let mut rows = Vec::new();
    for (label, shift) in scenarios {
        let within = p95 + shift <= rule.budget_ns;
        let tally = scenario(values, shift, within, rule, draws);
        let taken: Vec<i64> = tally
            .taken
            .iter()
            .map(|&taken| i64::try_from(taken).expect("a count of samples"))
            .collect();
        let taken = Sample::of_integers(&taken).expect("runs");
        let [first, second] = tally.fixed;
        rows.push(format!(
            "{name}\t{label} ({} us)\t{}, {}, {}\t{}\t{}\t{}\t{}, {}, {}\t{}, {}, {}",
            (p95 + shift - rule.budget_ns) / 1_000,
            taken.median(),
            taken.quantile(Level::percent::<90>()),
            taken.most(),
            tally.right,
            tally.wrong,
            tally.undecided,
            first[0],
            first[1],
            first[2],
            second[0],
            second[1],
            second[2],
        ));
    }
    rows
}

/// Verifies: REQ-CI-632, REQ-CI-633, FL-8. Technique: Monte Carlo
/// simulation on the laptop's measured latencies, seeded. Oracle: the
/// population's own 95th percentile, put on a known side of the budget.
#[test]
#[ignore = "a measurement: run it with --ignored when the sequential rule, the latency claims or the laptop's recorded latencies change (measurement 0344)"]
fn the_samples_a_latency_claim_needs_measured_on_the_laptop_s_latencies() {
    let mut draws = Draws(0x9E37_79B9_7F4A_7C15);
    println!(
        "device\tp95 against the budget\tsequential: samples median, p90, most\tright\twrong\tundecided\t\
         fixed 100: decided right, wrong, point right\tfixed 300: decided right, wrong, point right"
    );
    for name in ["pointer-motion-100", "touchpad-motion-100"] {
        let rows = table(
            name,
            &laptop(&format!("{name}.ns"), 1),
            &LATENCY,
            &[
                -3_000_000, -1_000_000, -500_000, -250_000, 250_000, 500_000, 1_000_000,
            ],
            &mut draws,
        );
        for row in rows {
            println!("{row}");
        }
    }
}

/// Verifies: REQ-CI-632. Technique: Monte Carlo simulation on the
/// laptop's measured first frames, seeded: the first frame of a passage
/// gated at its 95th percentile against two refreshes (decision 0225), its
/// runs drawn from the 20 first frames the overview and the window switcher
/// measured (measurement 0184), moved toward the budget as the latency
/// scenarios are. Oracle: the population's own 95th percentile, put on a
/// known side of the budget.
#[test]
#[ignore = "a measurement: run it with --ignored when the sequential rule or the frame-time gate change (measurement 0344)"]
fn the_runs_a_frame_time_claim_needs_measured_on_the_laptop_s_first_frames() {
    let mut draws = Draws(0xD1B5_4A32_D192_ED03);
    println!(
        "claim\tp95 against the budget\tsequential: runs median, p90, most\tright\twrong\tundecided\t\
         fixed 20: decided right, wrong, point right\tfixed 100: decided right, wrong, point right"
    );
    let rows = table(
        "first-frame",
        &laptop("first-frames.us", 1_000),
        &FIRST_FRAME,
        &[
            -3_000_000, -1_000_000, -500_000, 500_000, 1_000_000, 3_000_000,
        ],
        &mut draws,
    );
    for row in rows {
        println!("{row}");
    }
}
