// SPDX-License-Identifier: Apache-2.0

//! The confidence sequence and the budget's judgement held to their
//! promises by simulation: how often they err, measured over many runs
//! drawn from a distribution whose quantile is known, never their own
//! output. Every run is seeded, so the counts are the same each time.

use atomos_statistics::{BudgetSequence, Evidence, Level, QuantileSequence, Runs, Standing};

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
