// SPDX-License-Identifier: Apache-2.0

//! The confidence sequence and the budget's judgement held to their
//! promises by simulation: how often they err, measured over many runs
//! drawn from a distribution whose quantile is known, never their own
//! output. Every run is seeded, so the counts are the same each time.

use atomos_statistics::{
    BudgetSequence, Evidence, Level, MOST_RUNS, QuantileSequence, Runs, Sample, Standing,
};

/// 90 % and 95 %.
const NINETY: Level = Level::percent::<90>();
const NINETY_FIVE: Level = Level::percent::<95>();

/// A seeded source of uniform draws in [0, 1): xorshift64* (Vigna, 2016),
/// 53 bits of it.
struct Uniform(u64);

impl Uniform {
    fn draw(&mut self) -> f64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        let drawn = self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 11;
        #[expect(clippy::cast_precision_loss, reason = "53 bits, exact in f64")]
        let drawn = drawn as f64;
        drawn / 9_007_199_254_740_992.0
    }
}

/// The most errors of `runs` a bound of `rate` allows, with three standard
/// deviations of a binomial count for chance.
fn allowed(runs: u32, rate: f64) -> u32 {
    let runs = f64::from(runs);
    let most = runs * rate + 3.0 * (runs * rate * (1.0 - rate)).sqrt();
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a count of a few hundred"
    )]
    let most = most.floor() as u32;
    most
}

/// Verifies: REQ-CI-631. Technique: Monte Carlo simulation, seeded, of
/// 300 runs of 400 samples each from the uniform distribution, at the
/// levels 0.5 and 0.95 and 90 % confidence. Oracle: the sequence's
/// promise -- the uniform's quantile at `p` is `p`, and a run whose bounds
/// ever leave it out, at any of its 400 counts, is an error, which at
/// most a tenth of the runs may make (with three standard deviations for
/// chance: 45 of 300).
#[test]
fn the_sequence_holds_the_quantile_at_every_count_as_often_as_it_promises() {
    let mut uniform = Uniform(0x9E37_79B9_7F4A_7C15);
    for level in [0.5, 0.95] {
        let mut missed = 0;
        for _ in 0..300 {
            let mut sequence = QuantileSequence::new(Level::new(level).expect("a level"), NINETY);
            let mut ever = false;
            for _ in 0..400 {
                sequence.observe(uniform.draw()).expect("finite");
                ever |= sequence.lower().is_some_and(|lower| lower > level)
                    || sequence.upper().is_some_and(|upper| upper < level);
            }
            if ever {
                missed += 1;
            }
        }
        assert!(
            missed <= allowed(300, 0.10),
            "level {level}: {missed} of 300 runs left the quantile out"
        );
    }
}

/// Verifies: REQ-CI-632. Technique: Monte Carlo simulation, seeded, of
/// 400 runs of 600 samples each whose 95th percentile is exactly the
/// budget -- the boundary of both hypotheses, where every decision is an
/// error and errors are likeliest -- at 90 % confidence. Oracle: the
/// judgement's promise -- each decision wrong in at most a twentieth of
/// the runs, half of one less the confidence, however long they run (with
/// three standard deviations for chance: 33 of 400).
#[test]
fn a_budget_at_the_quantile_is_decided_either_way_as_seldom_as_promised() {
    let mut uniform = Uniform(0xD1B5_4A32_D192_ED03);
    let (mut within, mut above) = (0, 0);
    for _ in 0..400 {
        let mut judged = BudgetSequence::new(NINETY_FIVE, 0.95, NINETY).expect("a judgement");
        for _ in 0..600 {
            judged.observe(uniform.draw()).expect("finite");
        }
        match judged.standing() {
            Some(Standing::Within) => within += 1,
            Some(Standing::Above) => above += 1,
            _ => {}
        }
    }
    let most = allowed(400, 0.05);
    assert!(within <= most, "{within} of 400 decided within");
    assert!(above <= most, "{above} of 400 decided above");
}

/// Verifies: REQ-CI-632. Technique: Monte Carlo simulation, seeded, of
/// 200 runs whose 95th percentile lies clearly on one side of the budget
/// -- a fifth of the samples beyond it, then none at all. Oracle: the
/// worked count -- with a fifth beyond, the evidence against the budget
/// grows by some 0.12 in its logarithm a sample (the coins' divergence
/// from the nearest alternative), so that its threshold of 40 is passed
/// within some 60 samples, and every run decides above within 300; with
/// none beyond, every run decides within at exactly 98 samples.
#[test]
fn a_quantile_far_from_its_budget_is_decided_early_and_rightly() {
    let mut uniform = Uniform(0x2545_F491_4F6C_DD1D);
    for _ in 0..200 {
        let mut judged = BudgetSequence::new(NINETY_FIVE, 0.8, NINETY_FIVE).expect("a judgement");
        while judged.decided_at().is_none() && judged.sequence().count() < 300 {
            judged.observe(uniform.draw()).expect("finite");
        }
        assert_eq!(judged.standing(), Some(Standing::Above));
        assert!(judged.p_within() <= 0.025);
        let mut judged = BudgetSequence::new(NINETY_FIVE, 1.0, NINETY_FIVE).expect("a judgement");
        while judged.decided_at().is_none() {
            judged.observe(uniform.draw()).expect("finite");
        }
        assert_eq!(judged.standing(), Some(Standing::Within));
        assert_eq!(judged.decided_at(), Some(98));
    }
}

/// Verifies: REQ-CI-631, REQ-CI-632. Technique: Monte Carlo simulation,
/// seeded, of 300 runs of 400 samples drawn uniformly from the whole
/// numbers 0 to 9, whose ties sit at the quantile: at 0.45 the quantile is
/// the atom 4 (`F(3)` is 0.4, `F(4)` 0.5), and at 0.5 every value from 4
/// to 5 is a median (`F(4)` is exactly 0.5). Oracle: the sequence's
/// promise for a distribution with atoms -- its lower bound at or below
/// the least value that is the quantile and its upper bound at or above
/// the greatest, at every count, in nine runs of ten (45 of 300 with
/// chance) -- which a bound counting the samples at the threshold on the
/// wrong side breaks in most runs; and a budget of 4 for the median, where
/// `F(budget)` is exactly the level, decided above, wrongly, in at most a
/// twentieth of the runs (33 of 400 with chance).
#[test]
fn ties_at_the_quantile_are_held_on_both_sides() {
    let mut uniform = Uniform(0x6A09_E667_F3BC_C909);
    let mut digit = || (uniform.draw() * 10.0).floor();
    for (level, least, greatest) in [(0.45, 4.0, 4.0), (0.5, 4.0, 5.0)] {
        let mut missed = 0;
        for _ in 0..300 {
            let mut sequence = QuantileSequence::new(Level::new(level).expect("a level"), NINETY);
            let mut ever = false;
            for _ in 0..400 {
                sequence.observe(digit()).expect("finite");
                ever |= sequence.lower().is_some_and(|lower| lower > least)
                    || sequence.upper().is_some_and(|upper| upper < greatest);
            }
            if ever {
                missed += 1;
            }
        }
        assert!(
            missed <= allowed(300, 0.10),
            "level {level}: {missed} of 300 runs left a quantile out"
        );
    }
    let mut above = 0;
    for _ in 0..400 {
        let mut judged = BudgetSequence::new(Level::MEDIAN, 4.0, NINETY).expect("a judgement");
        for _ in 0..400 {
            judged.observe(digit()).expect("finite");
        }
        if judged.standing() == Some(Standing::Above) {
            above += 1;
        }
    }
    assert!(above <= allowed(400, 0.05), "{above} of 400 decided above");
}

/// One run of a claim as the hardware harness takes it: samples from
/// `draw` in recordings of 50, read after each, at most 600, judged at 95 %
/// against `budget`; the run and its stopped evidence as a record keeps it.
fn run(budget: f64, draw: &mut impl FnMut() -> f64) -> (BudgetSequence, Evidence) {
    let mut judged = BudgetSequence::new(NINETY_FIVE, budget, NINETY_FIVE).expect("a judgement");
    while judged.decided_at().is_none() && judged.sequence().count() < 600 {
        for _ in 0..50 {
            judged.observe(draw()).expect("finite");
        }
    }
    let (against_within, against_above) = judged.stopped().thousandths();
    let kept = Evidence::of_thousandths(against_within, against_above);
    (judged, kept)
}

/// Verifies: REQ-CI-661, REQ-CI-632. Technique: Monte Carlo simulation,
/// seeded, of 300 claims each run again after every run that did not pass,
/// up to 10 runs, whose 95th percentile lies just above the budget -- the
/// uniform's 0.95 against a budget of 0.945, where a pass is wrong and
/// likeliest. Oracle: the promise of the product of stopped e-values --
/// over all the runs of a claim, a wrong pass in at most half of one less
/// the confidence, 2.5 % (16 of 300 with three standard deviations for
/// chance) -- against the rule it replaces, each run read alone by its
/// point, which a rerun passes in most claims.
#[test]
fn a_claim_run_again_until_it_passes_passes_wrongly_as_seldom_as_promised() {
    let mut uniform = Uniform(0xBB67_AE85_84CA_A73B);
    let mut draw = || uniform.draw();
    let (mut combined_passed, mut point_passed) = (0, 0);
    for _ in 0..300 {
        let mut runs = Runs::new(NINETY_FIVE);
        let mut point_ever = false;
        for _ in 0..10 {
            let (judged, evidence) = run(0.945, &mut draw);
            point_ever |= judged.standing().is_some_and(Standing::holds);
            runs.take(evidence);
            if runs.decided().is_some() {
                break;
            }
        }
        if runs.decided() == Some(Standing::Within) {
            combined_passed += 1;
        }
        if point_ever {
            point_passed += 1;
        }
    }
    assert!(
        combined_passed <= allowed(300, 0.025),
        "{combined_passed} of 300 claims passed wrongly"
    );
    assert!(
        point_passed >= 150,
        "{point_passed} of 300 passed by a point"
    );
}

/// Verifies: REQ-CI-661. Technique: Monte Carlo simulation, seeded.
/// Oracle: a claim within its budget by a margin -- the uniform's 0.95
/// against 0.97 -- is decided within, rightly, by its runs combined in
/// every claim of 100 within ten runs.
#[test]
fn a_claim_within_its_budget_passes_once_its_runs_decide() {
    let mut uniform = Uniform(0x3C6E_F372_FE94_F82B);
    let mut draw = || uniform.draw();
    for _ in 0..100 {
        let mut runs = Runs::new(NINETY_FIVE);
        while runs.decided().is_none() && runs.count() < 10 {
            runs.take(run(0.97, &mut draw).1);
        }
        assert_eq!(runs.decided(), Some(Standing::Within));
    }
}

/// Whether the sign test that held runs to a bound before their median's
/// confidence sequence (CONTRIBUTING §5d rule 45 until 2026-12-28) decided
/// `within` of `runs` runs, `true`, or above it, `false`: from fifteen runs
/// on, the binomial 99 % interval of the median -- its order statistics
/// `l` and `u`, the largest `l` with `P(B <= l - 1)` at most 0.005 and the
/// least `u` with `P(B <= u - 1)` at least 0.995, `B` a binomial count of
/// `runs` coins of a half -- within where `u` runs or more lie at or below
/// the bound, above where fewer than `l` do. Written out here, in exact
/// integers, as the oracle of what that rule erred, which is why it went.
fn sign_test_decided(within: usize, runs: usize) -> Option<bool> {
    if runs < 15 {
        return None;
    }
    let all = 1_u64 << runs;
    // `at_most[k]`: how many of the 2^runs outcomes have k coins or fewer.
    let mut at_most = Vec::with_capacity(runs + 1);
    let (mut choose, mut sum) = (1_u64, 0_u64);
    let wide = |count: usize| u64::try_from(count).expect("at most 45");
    for k in 0..=runs {
        sum += choose;
        at_most.push(sum);
        choose = choose * wide(runs - k) / wide(k + 1);
    }
    let lower = (1..=runs).rev().find(|&l| 200 * at_most[l - 1] <= all);
    let upper = (1..=runs).find(|&u| 200 * at_most[u - 1] >= 199 * all);
    if upper.is_some_and(|upper| within >= upper) {
        Some(true)
    } else if lower.is_some_and(|lower| within < lower) {
        Some(false)
    } else {
        None
    }
}

/// Verifies: REQ-CI-619, REQ-CI-632. Technique: boundary (the order
/// statistics the sign test's interval took). Oracle: the binomial
/// distribution worked by hand -- of fifteen runs the third least to the
/// third most (`P(B <= 2)` = 121 / 32768, 0.37 %), of forty-five the
/// fourteenth to the thirty-second.
#[test]
fn the_sign_test_written_out_takes_the_order_statistics_it_named() {
    assert_eq!(sign_test_decided(13, 15), Some(true));
    assert_eq!(sign_test_decided(12, 15), None);
    assert_eq!(sign_test_decided(2, 15), Some(false));
    assert_eq!(sign_test_decided(3, 15), None);
    assert_eq!(sign_test_decided(15, 14), None);
    assert_eq!(sign_test_decided(32, 45), Some(true));
    assert_eq!(sign_test_decided(31, 45), None);
    assert_eq!(sign_test_decided(13, 45), Some(false));
    assert_eq!(sign_test_decided(14, 45), None);
}

/// Verifies: REQ-CI-619, REQ-CI-632. Technique: Monte Carlo simulation,
/// seeded, of 4,000 comparisons of up to 45 runs each whose median is
/// exactly the bound -- uniform runs against 0.5, the boundary of both
/// hypotheses, where every decision is an error and errors are likeliest --
/// each looked at after every run as rule 45 looks. Oracle: the promise of
/// a look -- each wrong decision at most half a per cent of comparisons a
/// side (33 of 4,000 with three standard deviations for chance) -- which
/// the runs' confidence sequence keeps and the sign test it replaced,
/// looked at up to 31 times at 99 % each, breaks: about 1.5 % a side
/// (measurement 0482), the reason it went.
#[test]
fn runs_at_their_bound_are_decided_wrongly_as_seldom_as_promised_and_the_sign_test_was_not() {
    let mut uniform = Uniform(0x510E_527F_ADE6_82D1);
    let comparisons = 4_000;
    let (mut sequence, mut sign) = ([0_u32; 2], [0_u32; 2]);
    for _ in 0..comparisons {
        let mut judged = BudgetSequence::median_of_runs(0.5).expect("a judgement");
        let (mut within, mut runs, mut signed) = (0, 0, None);
        while judged.wants_more(MOST_RUNS) || (signed.is_none() && runs < MOST_RUNS) {
            let run = uniform.draw();
            if judged.wants_more(MOST_RUNS) {
                judged.observe(run).expect("finite");
            }
            runs += 1;
            within += usize::from(run <= 0.5);
            if signed.is_none() {
                signed = sign_test_decided(within, runs);
            }
        }
        match judged.decided_at().and(judged.standing()) {
            Some(Standing::Within) => sequence[0] += 1,
            Some(Standing::Above) => sequence[1] += 1,
            _ => {}
        }
        match signed {
            Some(true) => sign[0] += 1,
            Some(false) => sign[1] += 1,
            None => {}
        }
    }
    let most = allowed(comparisons, 0.005);
    assert!(
        sequence.iter().all(|wrong| *wrong <= most),
        "the sequence decided {sequence:?} of {comparisons} at the bound"
    );
    assert!(
        sign.iter().all(|wrong| *wrong > most),
        "the sign test decided only {sign:?} of {comparisons} at the bound"
    );
}

/// How a rule ends comparisons of up to [`MOST_RUNS`] runs, each at or
/// below the bound with one probability: the shares decided within and
/// above, those judged by the median at the most, within and above, and
/// the mean count of runs.
#[derive(Debug, Default)]
struct Characteristic {
    decided: [f64; 2],
    by_median: [f64; 2],
    runs: f64,
}

impl Characteristic {
    /// Probability `weight` ended at `runs` runs, by `decided` or by the
    /// median, `within` or not.
    fn end(&mut self, weight: f64, runs: usize, decided: bool, within: bool) {
        let side = usize::from(!within);
        if decided {
            self.decided[side] += weight;
        } else {
            self.by_median[side] += weight;
        }
        #[expect(clippy::cast_precision_loss, reason = "at most 45")]
        let runs = runs as f64;
        self.runs += weight * runs;
    }
}

/// The confidence sequence's characteristic at `within`, the probability a
/// run lies at or below the bound, exactly: a run's distribution of how
/// many of its runs did after each, the states it decides in taken out.
/// Its evidence depends on that count alone, so one judgement fed that
/// many runs at 0.25 and the rest at 0.75, against 0.5, stands for every
/// order of them.
fn sequence_characteristic(within: f64) -> Characteristic {
    let mut characteristic = Characteristic::default();
    let start = BudgetSequence::median_of_runs(0.5).expect("a judgement");
    let mut states: Vec<Option<(BudgetSequence, f64)>> = vec![Some((start, 1.0))];
    for runs in 1..=MOST_RUNS {
        let mut next: Vec<Option<(BudgetSequence, f64)>> = vec![None; runs + 1];
        for (count, state) in states.iter().enumerate() {
            let Some((judged, weight)) = state else {
                continue;
            };
            for (value, chance, to) in [(0.25, within, count + 1), (0.75, 1.0 - within, count)] {
                let entry = next[to].get_or_insert_with(|| {
                    let mut taken = judged.clone();
                    taken.observe(value).expect("finite");
                    (taken, 0.0)
                });
                entry.1 += weight * chance;
            }
        }
        for state in &mut next {
            let Some((judged, weight)) = state else {
                continue;
            };
            let standing = judged.standing().expect("a run");
            if standing.decided() || runs == MOST_RUNS {
                characteristic.end(*weight, runs, standing.decided(), standing.holds());
                *state = None;
            }
        }
        states = next;
    }
    characteristic
}

/// The sign test's characteristic likewise, by [`sign_test_decided`], the
/// median of the most -- the lower of the middle two, as it read it --
/// judging what its looks left.
fn sign_test_characteristic(within: f64) -> Characteristic {
    let mut characteristic = Characteristic::default();
    let mut states = vec![1.0];
    for runs in 1..=MOST_RUNS {
        let mut next = vec![0.0; runs + 1];
        for (count, weight) in states.iter().enumerate() {
            next[count + 1] += weight * within;
            next[count] += weight * (1.0 - within);
        }
        for (count, weight) in next.iter_mut().enumerate() {
            if let Some(holds) = sign_test_decided(count, runs) {
                characteristic.end(*weight, runs, true, holds);
                *weight = 0.0;
            } else if runs == MOST_RUNS {
                characteristic.end(*weight, runs, false, 2 * count > runs);
                *weight = 0.0;
            }
        }
        states = next;
    }
    characteristic
}

/// Verifies: REQ-CI-619. Technique: exact computation over every count of
/// runs within the bound, against Monte Carlo simulation. Oracle: the two
/// readings agree -- 4,000 seeded comparisons of runs at the bound decide
/// as often as the exact distribution says, within three standard
/// deviations -- and the exact rates keep the promise: at the bound, each
/// side decided in at most half a per cent; far from it, every comparison
/// decided rightly within the most.
#[test]
fn the_runs_characteristic_is_the_simulated_one_and_keeps_its_promise() {
    let at_bound = sequence_characteristic(0.5);
    assert!(
        at_bound.decided.iter().all(|share| *share <= 0.005),
        "{at_bound:?}"
    );
    let total = at_bound
        .decided
        .iter()
        .chain(&at_bound.by_median)
        .sum::<f64>();
    assert!((total - 1.0).abs() < 1e-9, "{at_bound:?}");
    let sign = sign_test_characteristic(0.5);
    assert!(sign.decided.iter().all(|share| *share > 0.01), "{sign:?}");
    let far = sequence_characteristic(0.99);
    assert!(far.decided[0] > 0.999_999 && far.runs < 11.0, "{far:?}");
    let mut uniform = Uniform(0x9B05_688C_2B3E_6C1F);
    let comparisons = 4_000_u32;
    let mut decided = 0_u32;
    for _ in 0..comparisons {
        let mut judged = BudgetSequence::median_of_runs(0.5).expect("a judgement");
        while judged.wants_more(MOST_RUNS) {
            judged.observe(uniform.draw()).expect("finite");
        }
        decided += u32::from(judged.decided_at().is_some());
    }
    let expected = (at_bound.decided[0] + at_bound.decided[1]) * f64::from(comparisons);
    let deviation = (expected * (1.0 - expected / f64::from(comparisons))).sqrt();
    assert!(
        (f64::from(decided) - expected).abs() <= 3.0 * deviation + 1.0,
        "{decided} decided of {comparisons}, {expected:.1} expected"
    );
}

/// A seeded source of normal draws, Box and Muller's transform of two
/// uniform ones.
fn normal(uniform: &mut Uniform) -> f64 {
    let (first, second) = (1.0 - uniform.draw(), uniform.draw());
    (-2.0 * first.ln()).sqrt() * (std::f64::consts::TAU * second).cos()
}

/// The counts of runs `counts` held, as their mean, median and 90th
/// percentile, the last two by the one definition of a quantile.
fn said(counts: &[usize]) -> String {
    let counts: Vec<i64> = counts
        .iter()
        .map(|count| i64::try_from(*count).expect("at most 1,000"))
        .collect();
    let sample = Sample::of_integers(&counts).expect("comparisons");
    #[expect(
        clippy::cast_precision_loss,
        reason = "a few thousand counts of at most 1,000"
    )]
    let mean = counts.iter().sum::<i64>() as f64 / counts.len() as f64;
    format!(
        "{mean:.1} / {:.1} / {:.1}",
        sample.median(),
        sample.quantile(Level::percent::<90>())
    )
}

/// Measurement 0482: how many runs each rule needs and how it ends, exactly
/// over the probability that a run lies within the bound, and by seeded
/// simulation over a median 2, 5 and 10 % within its bound in log-normal
/// noise of 5 % and 10 % -- a quiet machine's, and a share's on one
/// processor under load (measurement 0343, item 8: quartiles 122 % and 138
/// %) -- the confidence sequence also without a most, to say what deciding
/// those would take.
#[test]
#[ignore = "a measurement: run it with --ignored when measurement 0482's figures are measured again"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn the_runs_a_median_held_to_its_bound_needs() {
    eprintln!(
        "p | sign test: decided within, above; by median within, above; mean runs | sequence: \
         likewise"
    );
    for within in [
        0.5, 0.55, 0.6, 0.65, 0.7, 0.75, 0.8, 0.85, 0.9, 0.95, 0.99, 1.0,
    ] {
        let line = |rule: &Characteristic| {
            format!(
                "{:.4} {:.4}; {:.4} {:.4}; {:.1}",
                rule.decided[0], rule.decided[1], rule.by_median[0], rule.by_median[1], rule.runs
            )
        };
        eprintln!(
            "{within:.2} | {} | {}",
            line(&sign_test_characteristic(within)),
            line(&sequence_characteristic(within))
        );
    }
    eprintln!(
        "noise, effect | runs (mean / median / 90th): sign test, sequence, sequence without a \
         most (to 1,000) | decided within of 45: sign test, sequence"
    );
    let mut uniform = Uniform(0x1F83_D9AB_FB41_BD6B);
    for spread in [0.05, 0.10] {
        for effect in [0.02_f64, 0.05, 0.10] {
            let median = (1.0 - effect).ln();
            let comparisons = 2_000;
            let (mut sign_runs, mut sequence_runs, mut open_runs) =
                (Vec::new(), Vec::new(), Vec::new());
            let (mut sign_within, mut sequence_within) = (0, 0);
            for _ in 0..comparisons {
                let runs: Vec<f64> = (0..1_000)
                    .map(|_| median + spread * normal(&mut uniform))
                    .collect();
                let (mut within, mut ended) = (0, MOST_RUNS);
                for (index, run) in runs.iter().take(MOST_RUNS).enumerate() {
                    within += usize::from(*run <= 0.0);
                    if let Some(holds) = sign_test_decided(within, index + 1) {
                        sign_within += usize::from(holds);
                        ended = index + 1;
                        break;
                    }
                }
                sign_runs.push(ended);
                let mut judged = BudgetSequence::median_of_runs(0.0).expect("a judgement");
                let mut capped = None;
                for run in &runs {
                    judged.observe(*run).expect("finite");
                    if capped.is_none() && !judged.wants_more(MOST_RUNS) {
                        capped = Some((judged.sequence().count(), judged.decided_at().is_some()));
                    }
                    if !judged.wants_more(runs.len()) {
                        break;
                    }
                }
                let (count, decided) = capped.expect("the most runs reached");
                sequence_runs.push(count);
                sequence_within +=
                    usize::from(decided && judged.standing() == Some(Standing::Within));
                open_runs.push(judged.sequence().count());
            }
            eprintln!(
                "{:.0} %, {:.0} % | {}, {}, {} | {sign_within}, {sequence_within} of {comparisons}",
                spread * 100.0,
                effect * 100.0,
                said(&sign_runs),
                said(&sequence_runs),
                said(&open_runs)
            );
        }
    }
}
