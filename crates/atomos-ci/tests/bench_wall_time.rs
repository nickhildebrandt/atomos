// SPDX-License-Identifier: Apache-2.0

//! Measurement 0428, its table: the build machine's wall time, the same
//! version of the bench twice, each figure regenerated from the runs kept
//! beside the test by the computations of atomos-statistics the bench asks
//! (CONTRIBUTING §13: a measurement says how to regenerate it).

/// The median of `values`, as the bench takes it: nought where there are
/// none.
fn median(values: &[f64]) -> f64 {
    atomos_statistics::Sample::new(values).map_or(0.0, |sample| sample.median())
}

/// What measurement 0428 records of the build machine's wall time, the
/// same version twice: a scenario a line -- its rounds a version, its
/// median wall time, the median of the threads others kept busy, its runs'
/// spread, its 95 % interval, the rounds a version that would resolve the
/// owner's 2 % (none where its runs resolve it), and the seconds its runs
/// took together; then its processor time's spread and the rounds that
/// would resolve 2 % of it by the same criterion, the figure of what
/// comparing processor time in the wall time's place would ask for; and
/// the spread of the wall time's ratio within a round, the candidate's over
/// the version before's, with the rounds a paired comparison of those
/// ratios would take to tell 2 % from none at 5 % with a power of 80 %,
/// the figure of what a paired order would ask for.
const RECORDED_0428: &str = "\
office-warm\t24\t11.2\t1.5\t0.011\t0.995\t1.012\t-\t573\t0.010\t-\t0.018\t7
laptop-cold\t10\t82.7\t2.9\t0.083\t0.830\t1.079\t902\t1906\t0.024\t100\t0.052\t54
laptop-warm\t24\t21.0\t36.4\t0.185\t0.896\t1.086\t1154\t1052\t0.095\t344\t0.145\t422
lobby-cold\t10\t74.2\t39.3\t0.213\t0.919\t1.302\t1580\t1487\t0.063\t374\t0.162\t526
lobby-warm\t24\t14.7\t57.2\t0.315\t0.905\t1.219\t2776\t720\t0.185\t1070\t0.097\t190
";

/// Requirement: measurement 0428's table regenerates from its runs, the
/// bench's own `runs.tsv` kept beside the test, by the bench's own
/// computation (CONTRIBUTING §13: a measurement says how to regenerate
/// it).
#[test]
fn measurement_0428_is_what_its_runs_say() {
    use std::fmt::Write as _;
    /// A scenario's times, the version before's and the candidate's.
    type Times = [Vec<f64>; 2];
    // Technique: golden data -- the runs atomos-build20 made of five
    // scenarios, the same version as both, on 2026-12-26. Oracle: the
    // record's table, each figure atomos-statistics' as the bench asks it:
    // `spread_within`, `compared` at 95 %, `rounds_to_resolve` against 2 %
    // and a sample's spread and median.
    let runs = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/bench/0428-build20-runs.tsv"
    ))
    .expect("the runs");
    let mut scenarios: Vec<(&str, Times, Times, Vec<f64>)> = Vec::new();
    for line in runs.lines().skip(1) {
        let fields: Vec<&str> = line.split('\t').collect();
        if fields[9] != "done" {
            continue;
        }
        let at = scenarios
            .iter()
            .position(|(name, ..)| *name == fields[0])
            .unwrap_or_else(|| {
                scenarios.push((fields[0], Times::default(), Times::default(), Vec::new()));
                scenarios.len() - 1
            });
        let version = usize::from(fields[1] == "candidate");
        let round: usize = fields[2].parse().expect("a round");
        let scenario = &mut scenarios[at];
        assert_eq!(scenario.1[version].len(), round, "the rounds in order");
        scenario.1[version].push(fields[3].parse().expect("a wall time"));
        scenario.2[version].push(fields[4].parse().expect("a processor time"));
        scenario
            .3
            .push(fields[5].parse().expect("the others' threads"));
    }
    let confidence = atomos_statistics::Criterion::Estimate.confidence();
    let judged = |[before, candidate]: &Times| {
        let shift = atomos_statistics::compared(before, candidate, confidence).expect("times");
        let wanted = shift
            .rounds_to_resolve(0.02, before.len())
            .map_or_else(|| "-".to_owned(), |wanted| wanted.to_string());
        let spread = atomos_statistics::spread_within(before, candidate).expect("runs");
        (spread, shift, wanted)
    };
    let mut said = String::new();
    for (name, walls, busy, others) in &scenarios {
        let (spread, shift, wanted) = judged(walls);
        let (busy_spread, _, busy_wanted) = judged(busy);
        let all: Vec<f64> = walls.concat();
        let ratios: Vec<f64> = walls[0]
            .iter()
            .zip(&walls[1])
            .map(|(before, candidate)| (candidate / before).ln())
            .collect();
        let paired = atomos_statistics::Sample::new(&ratios)
            .expect("rounds")
            .spread();
        let paired_rounds = ((1.960 + 0.842) * paired / 1.02_f64.ln()).powi(2).ceil();
        writeln!(
            said,
            "{name}\t{}\t{:.1}\t{:.1}\t{spread:.3}\t{:.3}\t{:.3}\t{wanted}\t{:.0}\t\
                 {busy_spread:.3}\t{busy_wanted}\t{paired:.3}\t{paired_rounds:.0}",
            walls[0].len(),
            median(&all),
            median(others),
            shift.low,
            shift.high,
            all.iter().sum::<f64>()
        )
        .expect("said");
    }
    assert_eq!(said, RECORDED_0428);
}
