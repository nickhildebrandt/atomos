// SPDX-License-Identifier: Apache-2.0

//! Measurement 0344, its bench part: whether the sequential judgement a
//! latency claim stops by (decision 0343) would decide the bench's
//! comparisons of two versions sooner than the Hodges-Lehmann shift and its
//! exact Mann-Whitney interval do (decision 0279, section 4).
//!
//! The rounds are measurement 0191's: develop against itself on
//! atomos-build and atomos-build8, each scenario's processor time a round
//! a version, the versions in turn. The sequential rule pairs each round's
//! two runs -- the ABBA design's pair, which a load that drifts over the
//! bench weighs on alike -- and judges the median of the pairs' logarithms
//! of the factor against the least change that counts, at the bench's 99 %.
//! Every draw is seeded, so the table is the same each time.

use atomos_ci::bench::CONFIDENCE;
use atomos_statistics::{BudgetSequence, Level, Sample, Standing, Verdict, compared};

/// A scenario's rounds: its processor time a round, before and candidate.
struct Rounds {
    scenario: String,
    before: Vec<f64>,
    candidate: Vec<f64>,
}

/// The rounds of measurement 0191 on `host`.
fn measured_on(host: &str) -> Vec<Rounds> {
    let path = format!(
        "{}/../../docs/measurements/0191-the-bench-s-baseline/{host}/runs.tsv",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{path}: {}", atomos_error::said(&error)));
    let mut all: Vec<Rounds> = Vec::new();
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split('\t').collect();
        let (scenario, version, cpu) = (fields[0], fields[1], fields[4]);
        let cpu: f64 = cpu.parse().expect("seconds");
        if all.last().is_none_or(|rounds| rounds.scenario != scenario) {
            all.push(Rounds {
                scenario: scenario.to_owned(),
                before: Vec::new(),
                candidate: Vec::new(),
            });
        }
        let rounds = all.last_mut().expect("a scenario");
        match version {
            "before" => rounds.before.push(cpu),
            _ => rounds.candidate.push(cpu),
        }
    }
    all
}

/// The sequential rule's verdict on the pairs' logarithms `differences`
/// against `least`, and the pair it decided at: slower where the median's
/// sequence lies above `ln(1 + least)`, faster where below its negative,
/// the same where within both.
fn sequential(differences: &[f64], least: f64) -> (Verdict, Option<usize>) {
    let bound = (1.0 + least).ln();
    let mut above = BudgetSequence::new(Level::MEDIAN, bound, CONFIDENCE).expect("a judgement");
    let mut below = BudgetSequence::new(Level::MEDIAN, -bound, CONFIDENCE).expect("a judgement");
    for (index, difference) in differences.iter().enumerate() {
        above.observe(*difference).expect("finite");
        below.observe(*difference).expect("finite");
        let verdict = match (above.standing(), below.standing()) {
            (Some(Standing::Above), _) => Some(Verdict::Slower),
            (_, Some(Standing::Within)) => Some(Verdict::Faster),
            (Some(Standing::Within), Some(Standing::Above)) => Some(Verdict::Same),
            _ => None,
        };
        if let Some(verdict) = verdict {
            return (verdict, Some(index + 1));
        }
    }
    (Verdict::Undecided, None)
}

/// A seeded source of standard normal draws: xorshift64* (Vigna, 2016)
/// and the Box-Muller transform.
struct Normal(u64);

impl Normal {
    fn uniform(&mut self) -> f64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        let drawn = self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 11;
        #[expect(clippy::cast_precision_loss, reason = "53 bits, exact in f64")]
        let drawn = drawn as f64;
        (drawn + 0.5) / 9_007_199_254_740_992.0
    }

    fn draw(&mut self) -> f64 {
        let (first, second) = (self.uniform(), self.uniform());
        (-2.0 * first.ln()).sqrt() * (std::f64::consts::TAU * second).cos()
    }
}

/// Verifies: REQ-CI-630, REQ-CI-632. Technique: comparison of two rules
/// on the same measured rounds, and Monte Carlo simulation, seeded.
/// Oracle: the verdicts each rule's own definition gives, and a factor
/// known by construction in the simulation.
#[test]
#[ignore = "a measurement: run it with --ignored when the bench's comparison or the sequential rule change (measurement 0344)"]
fn the_rounds_the_bench_needs_by_each_rule_measured_on_its_baseline() {
    println!(
        "host\tscenario\trounds\tleast\tfixed: verdict, interval\tsequential: verdict, at pair"
    );
    // Each scenario's least change that counts, as the table of budgets
    // bounds it (decision 0279 section 4); no release before's table, so
    // no cell of it is spent.
    let bounded = atomos_ci::bench::bounds::read(
        std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/budgets.tsv")),
        std::path::Path::new("/nonexistent/ci/budgets.tsv"),
        atomos_ci::verdict::today(),
    )
    .expect("the table of budgets")
    .scenarios;
    for host in ["atomos-build", "atomos-build8"] {
        for rounds in measured_on(host) {
            let least = bounded
                .get(&rounds.scenario)
                .expect("a scenario the table bounds")
                .least;
            let shift = compared(&rounds.before, &rounds.candidate, CONFIDENCE).expect("times");
            let differences: Vec<f64> = rounds
                .before
                .iter()
                .zip(&rounds.candidate)
                .map(|(before, candidate)| (candidate / before).ln())
                .collect();
            let (verdict, at) = sequential(&differences, least);
            println!(
                "{host}\t{}\t{}\t{least}\t{}, x{:.3} to {:.3}\t{}, {}",
                rounds.scenario,
                rounds.before.len(),
                shift.verdict(least).word(),
                shift.low,
                shift.high,
                verdict.word(),
                at.map_or_else(|| "-".to_owned(), |at| at.to_string())
            );
        }
    }
    // A candidate 10 % slower, each run's time log-normal with a spread of
    // 5 %, the processor time's on a loaded build machine (measurement
    // 0191): how often six rounds a version find it, and how many pairs the
    // sequential rule needs.
    let mut normal = Normal(0x9E37_79B9_7F4A_7C15);
    let (mut fixed_found, mut pairs) = (0, Vec::new());
    for _ in 0..400 {
        let mut run = |factor: f64| (factor.ln() + 0.05 * normal.draw()).exp() * 100.0;
        let rounds: Vec<(f64, f64)> = (0..50).map(|_| (run(1.0), run(1.10))).collect();
        let (before, candidate): (Vec<f64>, Vec<f64>) = rounds[..6].iter().copied().unzip();
        if compared(&before, &candidate, CONFIDENCE)
            .expect("times")
            .verdict(0.03)
            == Verdict::Slower
        {
            fixed_found += 1;
        }
        let differences: Vec<f64> = rounds
            .iter()
            .map(|(before, candidate)| (candidate / before).ln())
            .collect();
        let (verdict, at) = sequential(&differences, 0.03);
        pairs.push(if verdict == Verdict::Slower {
            i64::try_from(at.unwrap_or(0)).expect("a count of pairs")
        } else {
            99
        });
    }
    let pairs = Sample::of_integers(&pairs).expect("runs");
    println!(
        "10 % slower, 5 % spread: six rounds a version find it in {fixed_found} of 400; \
         the sequential rule needs {} pairs at the median, {} at the 90th percentile \
         (99: not within 50)",
        pairs.median(),
        pairs.quantile(Level::percent::<90>())
    );
}
