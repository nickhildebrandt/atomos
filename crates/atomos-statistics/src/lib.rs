// SPDX-License-Identifier: Apache-2.0

//! The statistics every measurement atomos judges is said in, each defined
//! once (decision 0343): the CI's judge of a run's time, the bench's
//! comparison of two versions, the fluidity harness's frames and latencies,
//! the hardware harness's claims, the test daemon's read costs, the speed
//! tests' medians and the readings that lean one way -- the compositor's pace,
//! a picture's tones -- ask it, and none has an estimator of its own.
//!
//! - **A sample** ([`Sample`]) is one or more finite values, so that an
//!   empty sample or a NaN cannot reach an estimator: each is refused, with
//!   its place, where the sample is made.
//! - **A level** ([`Level`]) -- a quantile's, a confidence -- is a
//!   probability strictly between nought and one, refused where it is made
//!   and, written as a percentage, where it is compiled.
//! - **A quantile** is Hyndman and Fan's eighth definition
//!   ([`Sample::quantile`]), the one they recommend: approximately
//!   median-unbiased whatever the distribution, so that a percentile held
//!   to a budget is read neither low nor high. Its median is the textbook
//!   one, the mean of the two middle values of an even count.
//!   Beside it stand the lower and the upper quantile
//!   ([`Sample::lower_quantile`], [`Sample::upper_quantile`]), values of
//!   the sample, for a reading no gate judges that must lean one way or
//!   equal another's -- the compositor's pace of a fade, the slower middle
//!   frame; the effect stage's order of its tests, which must equal
//!   `ci/legacy.sh`'s -- never for a measurement a gate judges; and the
//!   eighth found by selection where values are
//!   too many to sort ([`Sample::quantile_of_unordered`]).
//! - **The spread** ([`Sample::spread`]) is the median absolute deviation
//!   scaled to a normal distribution's standard deviation.
//! - **Two versions are compared** ([`compared`]) by the Hodges-Lehmann
//!   shift in the logarithm of time and the exact distribution-free
//!   interval of the Wilcoxon-Mann-Whitney test (decision 0279, section 4);
//!   the verdict is `same` only where the whole interval lies within the
//!   least change that counts, and `undecided` where it reaches past it.
//!   A wall time is judged by its estimate instead ([`Criterion`]; decision
//!   0279, question 12.1), and an undecided one says the runs that would
//!   decide it ([`Shift::rounds_to_resolve`]) and its runs' spread
//!   ([`spread_within`]).
//! - **A quantile against a budget** is judged sequentially
//!   ([`QuantileSequence`], [`BudgetSequence`]): a confidence sequence that
//!   holds the quantile at every sample at once, so that a run may stop as
//!   soon as it lies wholly on one side of the budget, and a run continued
//!   is the same test, not a second one (Howard and Ramdas, *Bernoulli*,
//!   2022).
//! - **Runs held to a bound** (CONTRIBUTING §5d rule 45) -- a share of
//!   speed, an app's memory -- are judged by the same sequence at their
//!   median and 99 % ([`BudgetSequence::median_of_runs`]), run by run, up
//!   to [`MOST_RUNS`], past which their median judges them, undecided.
//!   A fixed set of runs judged once says whether the same sequence over
//!   it decided its point ([`BudgetSequence::of_set`], [`DECIDED`],
//!   [`JUDGED_BY_ITS_POINT`]).
//!
//! - **Two coders' categories of the same items** agree as Cohen's kappa
//!   says ([`Agreement`]): the agreement beyond chance as a share of what
//!   lies beyond it, with its standard error -- the fault table's second
//!   coding, read against its first ([measurement
//!   0578](../../../docs/measurements/0578-the-fault-table-coded-twice.md)).
//!
//! The crate depends on nothing of this project but `atomos-error`, whose
//! macro declares its errors, and on no other crate: it is a leaf every
//! side of the workspace may reach.
//!
//! ```
//! use atomos_statistics::{Level, Sample};
//!
//! let sample = Sample::new(&[12.0, 10.0, 11.0, 13.0])?;
//! assert_eq!(sample.count(), 4);
//! assert_eq!(sample.median(), 11.5);
//! assert!((12.0..=13.0).contains(&sample.quantile(Level::percent::<90>())));
//! // An empty sample and a NaN are refused where the sample is made.
//! assert!(Sample::new(&[]).is_err());
//! assert!(Sample::new(&[f64::NAN]).is_err());
//! # Ok::<(), atomos_statistics::Refused>(())
//! ```

#![forbid(unsafe_code)]

mod agreement;
mod level;
mod refused;
mod runs;
mod sample;
mod sequence;
mod shift;

pub use agreement::Agreement;
pub use level::Level;
pub use refused::Refused;
pub use runs::{Evidence, Runs};
pub use sample::Sample;
pub use sequence::{
    BudgetSequence, DECIDED, FEWEST_RUNS, JUDGED_BY_ITS_POINT, MOST_RUNS, QuantileSequence,
    RUNS_CONFIDENCE, Standing,
};
pub use shift::{
    Criterion, Difference, POWER_SHARE, Shift, Verdict, compared, differed, spread_within,
};
