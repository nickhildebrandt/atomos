// SPDX-License-Identifier: Apache-2.0

//! Runs of one judgement combined: the product of their stopped e-values,
//! so that a claim run again after a red is the same test continued, not a
//! second look at a fresh one.
//!
//! **Why a product.** Each run stops its two e-processes at a stopping
//! time -- the sample that decided it, or its last -- and the value of a
//! nonnegative supermartingale stopped so is an e-value: its expectation
//! under its hypothesis is at most one (optional stopping). Given every run
//! before it, the next run's stopped value is again at most one in
//! expectation, whatever made someone run it again, so the running product
//! over runs is itself a nonnegative supermartingale, and Ville's
//! inequality bounds the chance that it ever passes `2 / (1 - confidence)`
//! by half of one less the confidence -- over every run there will ever
//! be. A rerun after a red cannot peek: it adds its evidence to what the
//! runs before it said, and the decision the product first reaches stands.
//!
//! **What is kept of a run** is its [`Evidence`]: the two logarithms of its
//! stopped e-values, in thousandths, rounded down -- a smaller e-value is
//! still one, so the rounding never makes a decision likelier than its
//! bound.

use crate::Level;
use crate::sample::rounded;
use crate::sequence::Standing;

/// What a run's samples say against each side of a budget: the natural
/// logarithms of its two e-processes' values where it stopped.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Evidence {
    against_within: f64,
    against_above: f64,
}

impl Evidence {
    /// No sample: an e-value of one each way.
    #[must_use]
    pub(crate) const fn none() -> Self {
        Self {
            against_within: 0.0,
            against_above: 0.0,
        }
    }

    /// The evidence of logarithms `against_within` and `against_above`.
    #[must_use]
    pub(crate) const fn new(against_within: f64, against_above: f64) -> Self {
        Self {
            against_within,
            against_above,
        }
    }

    /// The evidence a record kept: its logarithms in thousandths.
    #[must_use]
    pub fn of_thousandths(against_within: i64, against_above: i64) -> Self {
        let read = |thousandths: i64| crate::sample::nearest(thousandths) / 1_000.0;
        Self::new(read(against_within), read(against_above))
    }

    /// Its logarithms in thousandths, each rounded down, as a record keeps
    /// them: against the quantile being within the budget, then against
    /// its being above.
    #[must_use]
    pub fn thousandths(self) -> (i64, i64) {
        let kept = |logarithm: f64| rounded((logarithm * 1_000.0).floor());
        (kept(self.against_within), kept(self.against_above))
    }

    /// The logarithm of the e-value against the quantile being within its
    /// budget.
    #[must_use]
    pub const fn against_within(self) -> f64 {
        self.against_within
    }

    /// The logarithm of the e-value against its being above it.
    #[must_use]
    pub const fn against_above(self) -> f64 {
        self.against_above
    }
}

/// The runs of one judgement -- one claim on one machine and image --
/// combined in the order they ran: decided the first time the product of
/// their stopped e-values passes `2 / (1 - confidence)` on a side, a
/// decision that then stands.
#[derive(Debug, Clone, PartialEq)]
pub struct Runs {
    threshold: f64,
    against_within: f64,
    against_above: f64,
    count: usize,
    decided: Option<(Standing, usize)>,
}

impl Runs {
    /// No run yet, combined at `confidence`.
    #[must_use]
    pub fn new(confidence: Level) -> Self {
        Self {
            threshold: (2.0 / (1.0 - confidence.get())).ln(),
            against_within: 0.0,
            against_above: 0.0,
            count: 0,
            decided: None,
        }
    }

    /// The runs after one more, of `evidence`.
    pub fn take(&mut self, evidence: Evidence) {
        self.count += 1;
        self.against_within += evidence.against_within;
        self.against_above += evidence.against_above;
        if self.decided.is_none() {
            if self.against_above >= self.threshold {
                self.decided = Some((Standing::Within, self.count));
            } else if self.against_within >= self.threshold {
                self.decided = Some((Standing::Above, self.count));
            }
        }
    }

    /// How many runs it has taken.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// What the runs decided -- [`Standing::Within`] or [`Standing::Above`]
    /// -- where they did.
    #[must_use]
    pub fn decided(&self) -> Option<Standing> {
        self.decided.map(|(standing, _)| standing)
    }

    /// The run at which they decided, counted from one, where they did.
    #[must_use]
    pub fn decided_at(&self) -> Option<usize> {
        self.decided.map(|(_, count)| count)
    }
}

#[cfg(test)]
mod tests {
    use super::{Evidence, Runs};
    use crate::{Level, Standing};

    /// Verifies: REQ-CI-661. Technique: boundary (a logarithm a hair below
    /// a thousandth, a negative one, the round trip). Oracle:
    /// specification (rounded down, so that no e-value grows).
    #[test]
    fn evidence_is_kept_in_thousandths_rounded_down() {
        assert_eq!(Evidence::new(3.6889, -0.0001).thousandths(), (3_688, -1));
        assert_eq!(
            Evidence::of_thousandths(3_688, -1).thousandths(),
            (3_688, -1)
        );
        assert_eq!(Evidence::of_thousandths(1_500, 0).against_within(), 1.5);
        assert_eq!(Evidence::none().thousandths(), (0, 0));
    }

    /// Verifies: REQ-CI-661. Technique: scenario, boundary (the run whose
    /// evidence first reaches the threshold, a later run against it).
    /// Oracle: the threshold worked by hand -- 95 %'s `ln 40`, some 3.689:
    /// two runs of 2 each pass it at the second, and a decision stands.
    #[test]
    fn runs_decide_where_their_product_first_passes_the_threshold() {
        let mut runs = Runs::new(Level::percent::<95>());
        assert_eq!((runs.count(), runs.decided()), (0, None));
        runs.take(Evidence::of_thousandths(-300, 2_000));
        assert_eq!(runs.decided(), None);
        runs.take(Evidence::of_thousandths(-300, 2_000));
        assert_eq!(runs.decided(), Some(Standing::Within));
        assert_eq!(runs.decided_at(), Some(2));
        runs.take(Evidence::of_thousandths(9_000, -9_000));
        assert_eq!(runs.decided(), Some(Standing::Within));
        assert_eq!(runs.count(), 3);
        let mut above = Runs::new(Level::percent::<95>());
        above.take(Evidence::of_thousandths(3_689, 0));
        assert_eq!(above.decided(), Some(Standing::Above));
        let mut short = Runs::new(Level::percent::<95>());
        short.take(Evidence::of_thousandths(3_688, 0));
        assert_eq!(short.decided(), None);
    }
}
