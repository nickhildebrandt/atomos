// SPDX-License-Identifier: Apache-2.0

//! The runs of one reference animation, judged together
//! (desktop-quality FL-3 and FL-22).
//!
//! A batch is the runs of one animation a suite recorded: twenty in the
//! desktop's suites (FL-3), any number here, the share that must be valid
//! counted of those given. A run whose scene failed fails the batch: the
//! test, not the compositor, has to be put right. At least nine tenths of
//! the runs must be valid, or the batch says nothing of the frames; where
//! nothing else failed, that is an infrastructure failure -- the host was
//! too noisy, and the job runs again. Of the valid runs:
//!
//! - **dropped frames**: none, where the batch is gated (60 Hz on vkms, and
//!   120 Hz once the compositor showed twenty clean runs of twenty); where
//!   it is recorded, they are said and fail nothing;
//! - **the first frame**: its 95th percentile over the runs at most two
//!   refreshes after the trigger;
//! - **slack**: the median of the runs' medians, said, and where a
//!   baseline of the last release is given, at most a millisecond above
//!   it -- slack the compositor gives away is latency (FL-2).

use atomos_statistics::{Level, Sample};

use crate::run::{Run, Verdict};

/// The share of a batch's runs that must be valid, in thousandths.
pub const LEAST_VALID_PER_MILLE: usize = 900;

/// How far the slack's median may rise above the last release's, in
/// nanoseconds.
pub const SLACK_REGRESSION_NS: i64 = 1_000_000;

/// How dropped frames count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Policy {
    /// One fails the batch.
    Gated,
    /// They are said, and fail nothing.
    Recorded,
}

/// A batch, judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judgement {
    /// The runs.
    pub runs: usize,
    /// The valid ones.
    pub valid: usize,
    /// The invalid ones.
    pub invalid: usize,
    /// Those whose scene failed.
    pub failed: usize,
    /// New frames over the valid runs.
    pub frames: u64,
    /// Dropped frames over the valid runs.
    pub dropped: u64,
    /// Valid runs with a dropped frame.
    pub runs_with_drop: usize,
    /// Marginal frames over the valid runs.
    pub marginal: u64,
    /// The first frame's 95th percentile over the valid runs, in
    /// nanoseconds.
    pub first_frame_p95_ns: Option<i64>,
    /// The median of the valid runs' median slack, in nanoseconds.
    pub slack_median_ns: Option<i64>,
    /// The median of the runs' refresh periods, in nanoseconds.
    pub refresh_ns: Option<i64>,
    /// What fails the batch; nothing where it passed.
    pub findings: Vec<Finding>,
}

atomos_error::error! {
    /// What fails a batch.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Finding {
        /// Too few runs were valid: an infrastructure failure, which says
        /// nothing of the compositor.
        #[error(
            "{valid} of {runs} runs were valid, and nine tenths must be for the frames to be judged"
        )]
        TooFewValid {
            /// The valid runs.
            valid: usize,
            /// The runs.
            runs: usize,
        },
        /// A run's scene failed.
        #[error("{0} runs' scenes failed")]
        ScenesFailed(usize),
        /// Frames were dropped in a gated batch.
        #[error("{dropped} frames were dropped in {runs} runs")]
        Dropped {
            /// The frames.
            dropped: u64,
            /// The runs they were dropped in.
            runs: usize,
        },
        /// The first frame came late.
        #[error(
            "the first frame came {p95_ns} ns after the trigger at the 95th percentile, above two refreshes ({budget_ns} ns)"
        )]
        FirstFrameLate {
            /// Its 95th percentile.
            p95_ns: i64,
            /// Two refreshes.
            budget_ns: i64,
        },
        /// The slack rose above the last release's.
        #[error(
            "the slack's median is {median_ns} ns, more than a millisecond above the last release's {baseline_ns} ns"
        )]
        SlackRegressed {
            /// The batch's.
            median_ns: i64,
            /// The last release's.
            baseline_ns: i64,
        },
    }
}

impl Judgement {
    /// Whether nothing fails the batch.
    #[must_use]
    pub const fn passed(&self) -> bool {
        self.findings.is_empty()
    }

    /// Whether the batch failed for the host's noise alone: too few valid
    /// runs, and no scene failed.
    #[must_use]
    pub fn is_infrastructure_failure(&self) -> bool {
        matches!(self.findings[..], [Finding::TooFewValid { .. }])
    }
}

/// Judge `runs` together, dropped frames counting by `policy`, the slack
/// held to `slack_baseline_ns` where one is given.
#[must_use]
pub fn judged(runs: &[Run], policy: Policy, slack_baseline_ns: Option<i64>) -> Judgement {
    let animations: Vec<_> = runs
        .iter()
        .filter_map(|run| match &run.verdict {
            Verdict::Valid(animation) => Some(animation),
            _ => None,
        })
        .collect();
    let invalid = runs
        .iter()
        .filter(|run| matches!(run.verdict, Verdict::Invalid(_)))
        .count();
    let failed = runs.len() - animations.len() - invalid;
    let dropped: u64 = animations
        .iter()
        .map(|animation| u64::from(animation.dropped))
        .sum();
    let runs_with_drop = animations
        .iter()
        .filter(|animation| animation.dropped > 0)
        .count();
    let first_frames: Vec<i64> = animations
        .iter()
        .map(|animation| animation.first_frame_ns)
        .collect();
    let slacks: Vec<i64> = animations
        .iter()
        .filter_map(|animation| animation.slack(Level::MEDIAN))
        .collect();
    let refreshes: Vec<i64> = runs.iter().filter_map(|run| run.refresh_ns).collect();
    let mut judgement = Judgement {
        runs: runs.len(),
        valid: animations.len(),
        invalid,
        failed,
        frames: animations
            .iter()
            .map(|animation| u64::from(animation.frames))
            .sum(),
        dropped,
        runs_with_drop,
        marginal: animations
            .iter()
            .map(|animation| u64::from(animation.marginal))
            .sum(),
        first_frame_p95_ns: Sample::of_integers(&first_frames)
            .ok()
            .map(|sample| sample.quantile_rounded(Level::percent::<95>())),
        slack_median_ns: Sample::of_integers(&slacks)
            .ok()
            .as_ref()
            .map(Sample::median_rounded),
        refresh_ns: Sample::of_integers(&refreshes)
            .ok()
            .as_ref()
            .map(Sample::median_rounded),
        findings: Vec::new(),
    };
    judgement.findings = findings(&judgement, policy, slack_baseline_ns);
    judgement
}

/// What fails a batch so counted.
fn findings(judgement: &Judgement, policy: Policy, slack_baseline_ns: Option<i64>) -> Vec<Finding> {
    let mut findings = Vec::new();
    if judgement.failed > 0 {
        findings.push(Finding::ScenesFailed(judgement.failed));
    }
    if judgement.valid * 1000 < judgement.runs * LEAST_VALID_PER_MILLE || judgement.runs == 0 {
        // Too few runs say anything of the frames.
        findings.push(Finding::TooFewValid {
            valid: judgement.valid,
            runs: judgement.runs,
        });
        return findings;
    }
    if policy == Policy::Gated && judgement.dropped > 0 {
        findings.push(Finding::Dropped {
            dropped: judgement.dropped,
            runs: judgement.runs_with_drop,
        });
    }
    if let (Some(p95_ns), Some(refresh_ns)) = (judgement.first_frame_p95_ns, judgement.refresh_ns) {
        let budget_ns = 2 * refresh_ns;
        if p95_ns > budget_ns {
            findings.push(Finding::FirstFrameLate { p95_ns, budget_ns });
        }
    }
    if let (Some(median_ns), Some(baseline_ns)) = (judgement.slack_median_ns, slack_baseline_ns)
        && median_ns > baseline_ns + SLACK_REGRESSION_NS
    {
        findings.push(Finding::SlackRegressed {
            median_ns,
            baseline_ns,
        });
    }
    findings
}
